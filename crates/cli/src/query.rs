//! Query spec DSL (DESIGN.md §9.1): a typed JSON document replaces
//! the legacy `--query "var A=i.get(...); o.write16(...)"` JS `eval`.
//!
//! ```json
//! { "inputs":  { "A": "reg", "z20": "mem8" },
//!   "outputs": { "z20": "A + z20", "C": "carry(A + z20)" } }
//! ```
//!
//! - Input kinds are checked against the symbol: `reg` for A/X/Y,
//!   `flag` for C/Z/N/V, `mem8` for memory symbols.
//! - Expressions: integer literals (decimal, `0x..`, `$..`, `0b..`),
//!   input symbols, `+ - * / % & | ^ << >>`, comparisons
//!   (`== != < <= > >=`, yielding 0/1), unary `- ~ !`, parentheses,
//!   and the calls `carry(e)`, `carry(a,b)`, `zero(e)`,
//!   `negative(e)`, `low(e)`, `high(e)`, `overflow(a,b)`.
//!   Evaluation is in wrapping `u32`; output bytes truncate to `u8`.
//!   Division/modulo by zero yields 0. `carry(e)` is 1 iff the
//!   low byte of `e` overflowed (e > 0xff); `overflow(a,b)` is the
//!   signed 8-bit overflow of `a + b`.
//! - A spec is fingerprinted exactly like a scanned fragment: for
//!   each test vector, inputs take their base-image values
//!   ([`core::fingerprint::default_value`]) and each output
//!   expression is evaluated. The result is intersected over the
//!   store's `prints` table.
//!
//! The language is deliberately not Turing-complete — that is what
//! makes it safe to parse without an eval engine.

use opcodesifter_core::fingerprint::{default_value, Fingerprint, Symbol};
use opcodesifter_core::vector::{test_vectors, TestVector};
use opcodesifter_store::{FragmentHit, Store};
use std::collections::{BTreeMap, HashMap};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputKind {
    Reg,
    Flag,
    Mem8,
}

#[derive(Clone, Debug)]
pub struct QuerySpec {
    pub inputs: BTreeMap<Symbol, InputKind>,
    pub outputs: BTreeMap<Symbol, Expr>,
}

/// Parse and validate a spec JSON document.
pub fn parse_spec(text: &str) -> Result<QuerySpec, String> {
    let v: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("spec is not valid JSON: {e}"))?;
    let obj = v.as_object().ok_or("spec must be a JSON object")?;

    let mut inputs = BTreeMap::new();
    if let Some(ins) = obj.get("inputs") {
        let ins = ins.as_object().ok_or("\"inputs\" must be an object")?;
        for (name, kind) in ins {
            let sym = Symbol::parse(name)
                .ok_or_else(|| format!("unknown input symbol \"{name}\" (expected A/X/Y/C/Z/N/V/zXX/aXXXX/nXXXX)"))?;
            let kind_str = kind.as_str().ok_or_else(|| format!("input \"{name}\": kind must be a string"))?;
            let k = match kind_str {
                "reg" => InputKind::Reg,
                "flag" => InputKind::Flag,
                "mem8" => InputKind::Mem8,
                other => return Err(format!("input \"{name}\": unknown kind \"{other}\" (expected reg/flag/mem8)")),
            };
            let ok = match (sym, k) {
                (Symbol::A | Symbol::X | Symbol::Y, InputKind::Reg) => true,
                (Symbol::C | Symbol::Z | Symbol::N | Symbol::V, InputKind::Flag) => true,
                (Symbol::Zp(_) | Symbol::Abs(_) | Symbol::IndexedAbs(_, _), InputKind::Mem8) => true,
                _ => false,
            };
            if !ok {
                return Err(format!("input \"{name}\": kind \"{kind_str}\" does not match the symbol"));
            }
            inputs.insert(sym, k);
        }
    }

    let outs = obj.get("outputs").and_then(|o| o.as_object()).ok_or("\"outputs\" must be a non-empty object")?;
    if outs.is_empty() {
        return Err("\"outputs\" must be a non-empty object".to_string());
    }
    let mut outputs = BTreeMap::new();
    for (name, expr_text) in outs {
        let sym = Symbol::parse(name)
            .ok_or_else(|| format!("unknown output symbol \"{name}\""))?;
        let expr_text = expr_text.as_str().ok_or_else(|| format!("output \"{name}\": expression must be a string"))?;
        let expr = Expr::parse(expr_text)
            .map_err(|e| format!("output \"{name}\": {e}"))?;
        expr.validate(&inputs)
            .map_err(|e| format!("output \"{name}\": {e}"))?;
        outputs.insert(sym, expr);
    }
    Ok(QuerySpec { inputs, outputs })
}

/// Fingerprint a spec with the standard test vectors.
pub fn fingerprint_for_spec(spec: &QuerySpec, vecs: &[TestVector]) -> Fingerprint {
    let mut fp = Fingerprint::new();
    for (sym, expr) in &spec.outputs {
        let col: Vec<u8> = vecs
            .iter()
            .map(|vec| {
                let mut env: HashMap<Symbol, u32> = HashMap::new();
                for input_sym in spec.inputs.keys() {
                    env.insert(*input_sym, default_value(vec, *input_sym) as u32);
                }
                expr.eval(&env) as u8
            })
            .collect();
        fp.insert(*sym, col);
    }
    fp
}

/// Run a parsed spec against the store: fingerprint the spec, then
/// intersect over `prints` (ordering/limit handled by the store).
pub fn run_query(
    store: &Store,
    spec: &QuerySpec,
    limit: Option<usize>,
) -> Result<Vec<FragmentHit>, String> {
    let vecs = test_vectors();
    let fp = fingerprint_for_spec(spec, &vecs);
    store.query_by_fingerprint(&fp, limit).map_err(|e| e.to_string())
}

/// Filter fingerprint hits to occurrences where every requested
/// symbol is live-out (DESIGN-phase2.md §2.6): a hit is kept iff
/// at least one of its sources has a non-truncated context
/// covering all `requested` symbols (concrete symbols or a
/// covering data-dependent class). Each kept hit's `sources`
/// are narrowed to the files with a covering, non-truncated
/// context (sources are file-level; contexts are per-occurrence).
///
/// Errors if the database has no `contexts` rows at all (run
/// the `liveness` pass first).
pub fn apply_live_out(
    store: &Store,
    hits: Vec<FragmentHit>,
    requested: &[Symbol],
) -> Result<Vec<FragmentHit>, String> {
    let ids: Vec<i64> = hits.iter().map(|h| h.id).collect();
    let contexts = store.contexts_for_fragids(&ids).map_err(|e| e.to_string())?;
    if contexts.is_empty() && !hits.is_empty() {
        return Err(
            "no liveness contexts in this database — run `opcodesifter liveness --db <db>` first"
                .to_string(),
        );
    }
    use std::collections::{BTreeMap, BTreeSet};
    let mut by_frag: BTreeMap<i64, Vec<opcodesifter_store::ContextRecord>> = BTreeMap::new();
    for ctx in contexts {
        by_frag.entry(ctx.fragid).or_default().push(ctx);
    }
    let mut out = Vec::new();
    for mut hit in hits {
        let Some(ctxs) = by_frag.get(&hit.id) else { continue };
        let live_set: BTreeSet<String> = ctxs
            .iter()
            .filter(|c| {
                !c.truncated
                    && requested.iter().all(|sym| {
                        c.live_syms.contains(sym)
                            || c.live_classes.iter().any(|cl| cl.covers(*sym))
                    })
            })
            .map(|c| c.filename.clone())
            .collect();
        if live_set.is_empty() {
            continue;
        }
        hit.sources.retain(|s| live_set.contains(s));
        if !hit.sources.is_empty() {
            out.push(hit);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------- AST

#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    Num(u32),
    Var(Symbol),
    Neg(Box<Expr>),
    Not(Box<Expr>),
    BitNot(Box<Expr>),
    Bin(BinOp, Box<Expr>, Box<Expr>),
    Call { name: String, args: Vec<Expr> },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinOp {
    Add, Sub, Mul, Div, Mod,
    And, Or, Xor, Shl, Shr,
    Eq, Ne, Lt, Le, Gt, Ge,
}

impl Expr {
    pub fn parse(text: &str) -> Result<Expr, String> {
        let toks = lex(text)?;
        let mut p = Parser { toks, pos: 0 };
        let e = p.parse_expr()?;
        if p.peek() != Tok::Eof {
            return Err(format!("trailing input: {:?}", p.peek()));
        }
        Ok(e)
    }

    /// Every variable must be a declared input; every call must be
    /// a known function with the right arity.
    pub fn validate(&self, inputs: &BTreeMap<Symbol, InputKind>) -> Result<(), String> {
        match self {
            Expr::Num(_) => Ok(()),
            Expr::Var(sym) => {
                if inputs.contains_key(sym) {
                    Ok(())
                } else {
                    Err(format!("\"{}\" is not a declared input", sym.as_str()))
                }
            }
            Expr::Neg(e) | Expr::Not(e) | Expr::BitNot(e) => e.validate(inputs),
            Expr::Bin(_, a, b) => {
                a.validate(inputs)?;
                b.validate(inputs)
            }
            Expr::Call { name, args } => {
                let arity = match name.as_str() {
                    "carry" => {
                        if args.len() == 1 || args.len() == 2 { args.len() } else { return Err("carry() takes 1 or 2 arguments".into()); }
                    }
                    "zero" | "negative" | "low" | "high" => 1,
                    "overflow" => 2,
                    other => return Err(format!("unknown function \"{other}()\" (expected carry/zero/negative/low/high/overflow)")),
                };
                if arity != args.len() {
                    return Err(format!("{name}() takes {arity} argument(s)"));
                }
                for a in args {
                    a.validate(inputs)?;
                }
                Ok(())
            }
        }
    }

    pub fn eval(&self, env: &HashMap<Symbol, u32>) -> u32 {
        match self {
            Expr::Num(n) => *n,
            Expr::Var(sym) => env.get(sym).copied().unwrap_or(0),
            Expr::Neg(e) => (e.eval(env) as i32).wrapping_neg() as u32,
            Expr::Not(e) => u32::from(e.eval(env) == 0),
            Expr::BitNot(e) => !e.eval(env),
            Expr::Bin(op, a, b) => {
                let (x, y) = (a.eval(env), b.eval(env));
                match op {
                    BinOp::Add => x.wrapping_add(y),
                    BinOp::Sub => x.wrapping_sub(y),
                    BinOp::Mul => x.wrapping_mul(y),
                    BinOp::Div => if y == 0 { 0 } else { x / y },
                    BinOp::Mod => if y == 0 { 0 } else { x % y },
                    BinOp::And => x & y,
                    BinOp::Or => x | y,
                    BinOp::Xor => x ^ y,
                    BinOp::Shl => x.wrapping_shl(y & 31),
                    BinOp::Shr => x.wrapping_shr(y & 31),
                    BinOp::Eq => u32::from(x == y),
                    BinOp::Ne => u32::from(x != y),
                    BinOp::Lt => u32::from(x < y),
                    BinOp::Le => u32::from(x <= y),
                    BinOp::Gt => u32::from(x > y),
                    BinOp::Ge => u32::from(x >= y),
                }
            }
            Expr::Call { name, args } => match name.as_str() {
                "carry" => {
                    let sum: u32 = args.iter().map(|a| a.eval(env)).sum();
                    u32::from(sum > 0xff)
                }
                "zero" => u32::from(args[0].eval(env) & 0xff == 0),
                "negative" => u32::from(args[0].eval(env) & 0x80 != 0),
                "low" => args[0].eval(env) & 0xff,
                "high" => (args[0].eval(env) >> 8) & 0xff,
                "overflow" => {
                    // Signed 8-bit overflow of a + b.
                    let (a, b) = (args[0].eval(env) & 0xff, args[1].eval(env) & 0xff);
                    let sum = a.wrapping_add(b);
                    u32::from((a ^ sum) & (b ^ sum) & 0x80 != 0)
                }
                _ => 0, // unreachable after validate()
            },
        }
    }
}

// ---------------------------------------------------------------- lexer

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Num(u32),
    Ident(String),
    Op(String),
    LParen,
    RParen,
    Comma,
    Eof,
}

fn lex(text: &str) -> Result<Vec<Tok>, String> {
    let chars: Vec<char> = text.chars().collect();
    let mut toks = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        match c {
            '(' => { toks.push(Tok::LParen); i += 1; }
            ')' => { toks.push(Tok::RParen); i += 1; }
            ',' => { toks.push(Tok::Comma); i += 1; }
            '$' => {
                let start = i + 1;
                let mut j = start;
                while j < chars.len() && chars[j].is_ascii_hexdigit() {
                    j += 1;
                }
                if j == start {
                    return Err(format!("expected hex digits after $ at position {i}"));
                }
                let s: String = chars[start..j].iter().collect();
                let n = u32::from_str_radix(&s, 16).map_err(|_| format!("bad hex literal ${s}"))?;
                toks.push(Tok::Num(n));
                i = j;
            }
            '0'..='9' => {
                let start = i;
                // 0x / 0b prefixes
                if c == '0' && i + 1 < chars.len() && (chars[i + 1] == 'x' || chars[i + 1] == 'X' || chars[i + 1] == 'b' || chars[i + 1] == 'B') {
                    let radix = if chars[i + 1] == 'b' || chars[i + 1] == 'B' { 2 } else { 16 };
                    let mut j = i + 2;
                    while j < chars.len() && chars[j].is_digit(radix) {
                        j += 1;
                    }
                    if j == i + 2 {
                        return Err(format!("bad numeric literal at position {start}"));
                    }
                    let s: String = chars[i + 2..j].iter().collect();
                    let n = u32::from_str_radix(&s, radix).map_err(|_| format!("bad numeric literal at position {start}"))?;
                    toks.push(Tok::Num(n));
                    i = j;
                } else {
                    let mut j = i;
                    while j < chars.len() && chars[j].is_ascii_digit() {
                        j += 1;
                    }
                    let s: String = chars[start..j].iter().collect();
                    let n: u32 = s.parse().map_err(|_| format!("bad numeric literal {s}"))?;
                    toks.push(Tok::Num(n));
                    i = j;
                }
            }
            _ if c.is_ascii_alphabetic() || c == '_' => {
                let start = i;
                let mut j = i;
                while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
                    j += 1;
                }
                toks.push(Tok::Ident(chars[start..j].iter().collect()));
                i = j;
            }
            '<' | '>' | '=' | '!' => {
                let two: String = chars[i..(i + 2).min(chars.len())].iter().collect();
                if ["<<", ">>", "<=", ">=", "==", "!="].contains(&two.as_str()) {
                    toks.push(Tok::Op(two));
                    i += 2;
                } else if c == '<' || c == '>' {
                    toks.push(Tok::Op(c.to_string()));
                    i += 1;
                } else {
                    return Err(format!("unexpected character '{c}' at position {i}"));
                }
            }
            '+' | '-' | '*' | '/' | '%' | '&' | '|' | '^' | '~' => {
                toks.push(Tok::Op(c.to_string()));
                i += 1;
            }
            _ => return Err(format!("unexpected character '{c}' at position {i}")),
        }
    }
    toks.push(Tok::Eof);
    Ok(toks)
}

// ---------------------------------------------------------------- parser

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Tok {
        self.toks[self.pos.min(self.toks.len() - 1)].clone()
    }
    fn next(&mut self) -> Tok {
        let t = self.peek();
        self.pos += 1;
        t
    }
    fn eat_op(&mut self, op: &str) -> bool {
        if self.peek() == Tok::Op(op.to_string()) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_expr(&mut self) -> Result<Expr, String> {
        self.parse_or()
    }
    fn parse_or(&mut self) -> Result<Expr, String> {
        let mut e = self.parse_xor()?;
        while self.eat_op("|") {
            let r = self.parse_xor()?;
            e = Expr::Bin(BinOp::Or, Box::new(e), Box::new(r));
        }
        Ok(e)
    }
    fn parse_xor(&mut self) -> Result<Expr, String> {
        let mut e = self.parse_and()?;
        while self.eat_op("^") {
            let r = self.parse_and()?;
            e = Expr::Bin(BinOp::Xor, Box::new(e), Box::new(r));
        }
        Ok(e)
    }
    fn parse_and(&mut self) -> Result<Expr, String> {
        let mut e = self.parse_cmp()?;
        while self.eat_op("&") {
            let r = self.parse_cmp()?;
            e = Expr::Bin(BinOp::And, Box::new(e), Box::new(r));
        }
        Ok(e)
    }
    fn parse_cmp(&mut self) -> Result<Expr, String> {
        let e = self.parse_shift()?;
        let op = match self.peek() {
            Tok::Op(ref s) => match s.as_str() {
                "==" => Some(BinOp::Eq),
                "!=" => Some(BinOp::Ne),
                "<" => Some(BinOp::Lt),
                "<=" => Some(BinOp::Le),
                ">" => Some(BinOp::Gt),
                ">=" => Some(BinOp::Ge),
                _ => None,
            },
            _ => None,
        };
        if let Some(op) = op {
            self.next();
            let r = self.parse_shift()?;
            Ok(Expr::Bin(op, Box::new(e), Box::new(r)))
        } else {
            Ok(e)
        }
    }
    fn parse_shift(&mut self) -> Result<Expr, String> {
        let mut e = self.parse_add()?;
        loop {
            let op = if self.eat_op("<<") {
                BinOp::Shl
            } else if self.eat_op(">>") {
                BinOp::Shr
            } else {
                break;
            };
            let r = self.parse_add()?;
            e = Expr::Bin(op, Box::new(e), Box::new(r));
        }
        Ok(e)
    }
    fn parse_add(&mut self) -> Result<Expr, String> {
        let mut e = self.parse_mul()?;
        loop {
            let op = if self.eat_op("+") {
                BinOp::Add
            } else if self.eat_op("-") {
                BinOp::Sub
            } else {
                break;
            };
            let r = self.parse_mul()?;
            e = Expr::Bin(op, Box::new(e), Box::new(r));
        }
        Ok(e)
    }
    fn parse_mul(&mut self) -> Result<Expr, String> {
        let mut e = self.parse_unary()?;
        loop {
            let op = if self.eat_op("*") {
                BinOp::Mul
            } else if self.eat_op("/") {
                BinOp::Div
            } else if self.eat_op("%") {
                BinOp::Mod
            } else {
                break;
            };
            let r = self.parse_unary()?;
            e = Expr::Bin(op, Box::new(e), Box::new(r));
        }
        Ok(e)
    }
    fn parse_unary(&mut self) -> Result<Expr, String> {
        if self.eat_op("-") {
            Ok(Expr::Neg(Box::new(self.parse_unary()?)))
        } else if self.eat_op("~") {
            Ok(Expr::BitNot(Box::new(self.parse_unary()?)))
        } else if self.eat_op("!") {
            Ok(Expr::Not(Box::new(self.parse_unary()?)))
        } else {
            self.parse_primary()
        }
    }
    fn parse_primary(&mut self) -> Result<Expr, String> {
        match self.next() {
            Tok::Num(n) => Ok(Expr::Num(n)),
            Tok::LParen => {
                let e = self.parse_expr()?;
                if self.next() != Tok::RParen {
                    return Err("expected )".into());
                }
                Ok(e)
            }
            Tok::Ident(name) => {
                if self.peek() == Tok::LParen {
                    self.next(); // (
                    let mut args = Vec::new();
                    if self.peek() != Tok::RParen {
                        loop {
                            args.push(self.parse_expr()?);
                            if self.next() == Tok::RParen {
                                break;
                            }
                            // next() consumed ',' or something else;
                            // loop continues only if it was a comma.
                            // (We already consumed the separator.)
                            if self.toks[self.pos - 1] != Tok::Comma {
                                return Err("expected , or ) in call".into());
                            }
                        }
                    } else {
                        self.next(); // )
                    }
                    Ok(Expr::Call { name, args })
                } else if let Some(sym) = Symbol::parse(&name) {
                    Ok(Expr::Var(sym))
                } else {
                    Err(format!("unknown identifier \"{name}\""))
                }
            }
            t => Err(format!("unexpected token {t:?}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn eval(text: &str, env: &[(Symbol, u32)]) -> u32 {
        let e = Expr::parse(text).unwrap();
        let env: HashMap<Symbol, u32> = env.iter().copied().collect();
        e.eval(&env)
    }

    #[test]
    fn precedence_and_literals() {
        assert_eq!(eval("1+2*3", &[]), 7);
        assert_eq!(eval("(1+2)*3", &[]), 9);
        assert_eq!(eval("$20+0x10", &[]), 0x30);
        assert_eq!(eval("0b1010", &[]), 10);
        assert_eq!(eval("0x2000>>8", &[]), 0x20);
        assert_eq!(eval("1<<4", &[]), 16);
        assert_eq!(eval("~0xff", &[]), !0xffu32);
        assert_eq!(eval("-1", &[]), 0xffff_ffff);
    }

    #[test]
    fn flags_and_helpers() {
        assert_eq!(eval("carry(0xff+1)", &[]), 1);
        assert_eq!(eval("carry(0x10+0x20)", &[]), 0);
        assert_eq!(eval("carry(0xff,1)", &[]), 1);
        assert_eq!(eval("zero(0x100)", &[]), 1);
        assert_eq!(eval("negative(0x80)", &[]), 1);
        assert_eq!(eval("low(0x123)", &[]), 0x23);
        assert_eq!(eval("high(0x123)", &[]), 1);
        assert_eq!(eval("overflow(0x7f,1)", &[]), 1);
        assert_eq!(eval("overflow(0x7f,0xff)", &[]), 0);
        assert_eq!(eval("A+z20", &[(Symbol::A, 3), (Symbol::Zp(0x20), 4)]), 7);
        assert_eq!(eval("1/0", &[]), 0);
        assert_eq!(eval("3==3", &[]), 1);
    }

    #[test]
    fn parse_errors() {
        assert!(Expr::parse("A +").is_err());
        assert!(Expr::parse("bogus").is_err());
        assert!(Expr::parse("1 2").is_err());
        assert!(parse_spec("not json").is_err());
        assert!(parse_spec(r#"{"outputs":{}}"#).is_err());
        // undeclared variable
        assert!(parse_spec(r#"{"inputs":{"A":"reg"},"outputs":{"z20":"z21+1"}}"#).is_err());
        // kind mismatch
        assert!(parse_spec(r#"{"inputs":{"A":"mem8"},"outputs":{"A":"1"}}"#).is_err());
        // unknown function
        assert!(parse_spec(r#"{"inputs":{},"outputs":{"A":"sqrt(4)"}}"#).is_err());
    }

    #[test]
    fn spec_fingerprint_matches_fragment_semantics() {
        // CLC; ADC #$01  ==  A := A+1 . The spec fingerprint must
        // equal the executor's fingerprint for that fragment.
        use opcodesifter_core::executor::Executor;
        use opcodesifter_core::fingerprint::fingerprints;
        use opcodesifter_executor_6502::new_executor;

        let spec = parse_spec(
            r#"{"inputs":{"A":"reg"},"outputs":{"A":"A+1"}}"#,
        )
        .unwrap();
        let vecs = test_vectors();
        let spec_fp = fingerprint_for_spec(&spec, &vecs);

        let mut exec = new_executor();
        let results: Vec<_> = vecs.iter().map(|v| exec.run(&[0x18, 0x69, 0x01], v).unwrap()).collect();
        let frag_fp = fingerprints(&vecs, &results);
        assert_eq!(spec_fp[&Symbol::A], frag_fp[&Symbol::A]);

        // carry spec must match ADC $20 behaviour on C
        let spec2 = parse_spec(
            r#"{"inputs":{"A":"reg","z20":"mem8"},"outputs":{"A":"A+z20","C":"carry(A+z20)"}}"#,
        )
        .unwrap();
        let spec2_fp = fingerprint_for_spec(&spec2, &vecs);
        let results3: Vec<_> = vecs
            .iter()
            .map(|v| exec.run(&[0x18, 0x65, 0x20], v).unwrap()) // CLC; ADC $20
            .collect();
        let frag_fp3 = fingerprints(&vecs, &results3);
        assert_eq!(spec2_fp[&Symbol::A], frag_fp3[&Symbol::A]);
        assert_eq!(spec2_fp[&Symbol::C], frag_fp3[&Symbol::C]);
    }

    fn scan_corpus(bytes: &[u8]) -> (Store, std::path::PathBuf, std::path::PathBuf) {
        use crate::scan::{scan_files, ScanOptions};
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("opcodesifter-m3-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("corpus.bin");
        std::fs::write(&src, bytes).unwrap();
        let db = dir.join("test.db");
        let out = scan_files(&ScanOptions {
            db: db.clone(),
            create: true,
            files: vec![src.clone()],
            verbose: false,
            jobs: 1,
            min_len: 2,
            max_len: 32,
            variant: opcodesifter_core::opcode::CpuVariant::Nmos,
            decode_first: false,
            platform: None,
        })
        .unwrap();
        assert!(out.file_errors.is_empty());
        (Store::open(&db).unwrap(), db, src)
    }

    #[test]
    fn end_to_end_scan_query_export_on_golden_corpus() {
        // CLC;ADC $20;STA $20 | LDA #$42;STA $20 | CLC;ADC #$01;STA $21
        let corpus = [
            0x18, 0x65, 0x20, 0x85, 0x20, 0xa9, 0x42, 0x85, 0x20, 0x18, 0x69, 0x01, 0x85, 0x21,
        ];
        let (store, db, src) = scan_corpus(&corpus);
        let src_name = src.display().to_string();

        // Math query 1 (DESIGN §9.1 example): A+z20 with carry.
        let spec = parse_spec(
            r#"{"inputs":{"A":"reg","z20":"mem8"},"outputs":{"z20":"A+z20","C":"carry(A+z20)"}}"#,
        )
        .unwrap();
        let hits = run_query(&store, &spec, None).unwrap();
        assert!(
            hits.iter().any(|h| h.insns == vec![0x18, 0x65, 0x20, 0x85, 0x20]),
            "ADC $20;STA $20 must be a hit: {:?}",
            hits.iter().map(|h| &h.insns).collect::<Vec<_>>()
        );
        // Provenance survives to the hit: ADC routine comes from this file.
        let adc = hits.iter().find(|h| h.insns == vec![0x18, 0x65, 0x20, 0x85, 0x20]).unwrap();
        assert!(adc.sources.iter().any(|f| f == &src_name));
        // Ordered len DESC: longest hits first.
        for w in hits.windows(2) {
            assert!(w[0].len >= w[1].len);
        }

        // Math query 2: A+1 into A and the first zp cell. Note the
        // canonical form: STA $21 canonicalizes to STA $20 because
        // $21 is this fragment's first zp address (see canon.rs).
        let spec2 = parse_spec(
            r#"{"inputs":{"A":"reg"},"outputs":{"A":"A+1","z20":"A+1"}}"#,
        )
        .unwrap();
        let hits2 = run_query(&store, &spec2, None).unwrap();
        assert!(hits2.iter().any(|h| h.insns == vec![0x18, 0x69, 0x01, 0x85, 0x20]));

        // Math query 3: copy A to zp (STA $20 == z20 := A). Note the
        // pure constant routine LDA #$42;STA $20 would *not* be a
        // hit for a constant spec — constant-output fragments are
        // filtered as boring at scan time (is_boring) and never
        // reach the DB.
        let spec3 = parse_spec(
            r#"{"inputs":{"A":"reg"},"outputs":{"z20":"A"}}"#,
        )
        .unwrap();
        let hits3 = run_query(&store, &spec3, None).unwrap();
        assert!(hits3.iter().any(|h| h.insns == vec![0x85, 0x20]));

        // Limit is honored.
        assert!(run_query(&store, &spec, Some(1)).unwrap().len() <= 1);

        // Export: one JSONL line per cluster, pareto + freq + inputs.
        let out_path = db.with_extension("jsonl");
        let summary = crate::export_jsonl(&store, &out_path).unwrap();
        assert!(summary.clusters > 0 && summary.pareto_members > 0);
        let text = std::fs::read_to_string(&out_path).unwrap();
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), summary.clusters);
        for line in &lines {
            assert!(line.get("cluster").is_some());
            assert!(line["fingerprint"].is_object());
            assert!(!line["pareto"].as_array().unwrap().is_empty());
            for m in line["pareto"].as_array().unwrap() {
                assert!(m["freq"].as_i64().unwrap() >= 1);
            }
        }
        // The ADC cluster must show recomputed inputs including A and z20
        // (at least via its pareto member's n_inputs / cluster inputs).
        let adc_line = lines.iter().find(|l| {
            l["pareto"].as_array().unwrap().iter().any(|m| {
                m["insns"].as_array().map(|a| a.iter().map(|x| x.as_u64().unwrap() as u8).collect::<Vec<_>>())
                    == Some(vec![0x18, 0x65, 0x20, 0x85, 0x20])
            })
        });
        assert!(adc_line.is_some(), "ADC cluster missing from export");
        let inputs: Vec<&str> = adc_line.unwrap()["inputs"]
            .as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
        // Executor-tagged inputs are memory reads (z20); the A
        // dependency shows up as fingerprint variation, not here.
        assert!(inputs.contains(&"z20"), "inputs={inputs:?}");
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&out_path);
        let _ = std::fs::remove_file(&src);
    }

    #[test]
    fn framebuffer_query_finds_hand_assembled_routine() {
        // testdata/framebuffer.bin: a 105-byte hand-assembled routine
        // computing 0x2000 + (A&7)*0x400 + ((A>>3)&7)*0x80 + (A>>6)*0x28
        // into z20 (low) / z21 (high). Needs --max-len > 32.
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/framebuffer.bin");
        use crate::scan::{scan_files, ScanOptions};
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(10_000);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let db = std::env::temp_dir().join(format!("opcodesifter-fb-{}-{n}.db", std::process::id()));
        let outcome = scan_files(&ScanOptions {
            db: db.clone(),
            create: true,
            files: vec![path.clone()],
            verbose: false,
            jobs: 1,
            min_len: 2,
            max_len: 128,
            variant: opcodesifter_core::opcode::CpuVariant::Nmos,
            decode_first: false,
            platform: None,
        })
        .unwrap();
        assert!(outcome.file_errors.is_empty());
        let store = Store::open(&db).unwrap();
        let spec = parse_spec(
            r#"{"inputs":{"A":"reg"},"outputs":{"z20":"0x2000 + (A&7)*0x400 + ((A>>3)&7)*0x80 + (A>>6)*0x28","z21":"(0x2000 + (A&7)*0x400 + ((A>>3)&7)*0x80 + (A>>6)*0x28)>>8"}}"#,
        )
        .unwrap();
        let hits = run_query(&store, &spec, Some(5)).unwrap();
        assert!(!hits.is_empty(), "framebuffer routine must be found");
        assert!(hits[0].len >= 100, "longest hit should be the whole routine");
        assert!(!hits[0].sources.is_empty());
        // Spot-check the spec fingerprint against the formula for
        // the 5 constant vectors (A = 00, 01, 80, FE, FF).
        let vecs = test_vectors();
        let fp = fingerprint_for_spec(&spec, &vecs);
        for (i, a) in [0x00u32, 0x01, 0x80, 0xfe, 0xff].iter().enumerate() {
            let addr = 0x2000 + (a & 7) * 0x400 + ((a >> 3) & 7) * 0x80 + (a >> 6) * 0x28;
            assert_eq!(fp[&Symbol::Zp(0x20)][i], (addr & 0xff) as u8);
            assert_eq!(fp[&Symbol::Zp(0x21)][i], (addr >> 8) as u8);
        }
        let _ = std::fs::remove_file(&db);
    }

    #[test]
    fn scan_and_query_rts_terminated_routines() {
        // testdata/rts.bin (Phase 2, caller-frame execution):
        //   INC $20; RTS
        //   LDX #$04; INC $20; DEX; BNE loop   (bounded loop)
        //   LDA #$42; STA $20; RTS              (constant: boring)
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/rts.bin");
        assert!(path.exists(), "testdata/rts.bin fixture");
        use crate::scan::{scan_files, ScanOptions};
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(30_000);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let db = std::env::temp_dir().join(format!("opcodesifter-rts-{}-{n}.db", std::process::id()));
        let outcome = scan_files(&ScanOptions {
            db: db.clone(),
            create: true,
            files: vec![path],
            verbose: false,
            jobs: 1,
            min_len: 2,
            max_len: 32,
            variant: opcodesifter_core::opcode::CpuVariant::Nmos,
            decode_first: false,
            platform: None,
        })
        .unwrap();
        assert!(outcome.file_errors.is_empty());
        let store = Store::open(&db).unwrap();

        // The RTS-terminated INC routine is discoverable.
        let spec = parse_spec(
            r#"{"inputs":{"z20":"mem8"},"outputs":{"z20":"z20+1"}}"#,
        )
        .unwrap();
        let hits = run_query(&store, &spec, None).unwrap();
        assert!(
            hits.iter().any(|h| h.insns == vec![0xe6, 0x20, 0x60]),
            "INC $20; RTS must be stored: {:?}",
            hits.iter().map(|h| &h.insns).collect::<Vec<_>>()
        );
        let inc_rts = hits.iter().find(|h| h.insns == vec![0xe6, 0x20, 0x60]).unwrap();
        assert_eq!(inc_rts.cycles_min, 11); // INC 5 + RTS 6
        assert!(!inc_rts.sources.is_empty());

        // The internally bounded loop is stored with its exact
        // cycle count (LDX 2 + 3*(5+2+3) + (5+2+2) = 41).
        let spec2 = parse_spec(
            r#"{"inputs":{"z20":"mem8"},"outputs":{"z20":"z20+4","X":"0"}}"#,
        )
        .unwrap();
        let hits2 = run_query(&store, &spec2, None).unwrap();
        let loop_hit = hits2
            .iter()
            .find(|h| h.insns == vec![0xa2, 0x04, 0xe6, 0x20, 0xca, 0xd0, 0xfb]);
        assert!(loop_hit.is_some(), "bounded loop must be stored");
        assert_eq!(loop_hit.unwrap().cycles_min, 41);
        let _ = std::fs::remove_file(&db);
    }

    #[test]
    fn apply_live_out_truncated_and_classes() {
        use opcodesifter_core::liveness::LiveClass;
        use opcodesifter_core::provenance::Provenance;
        use opcodesifter_store::{ContextRecord, FragmentRecord};
        use std::collections::BTreeMap;
        let mut store = Store::open_in_memory().unwrap();
        let vecs = test_vectors();
        let mut fp: Fingerprint = BTreeMap::new();
        fp.insert(Symbol::A, vecs.iter().map(|v| v.registers().a).collect());
        let (id, _, _) = store
            .insert_record(&FragmentRecord {
                insns: vec![0xa9, 0x42],
                cycles_min: 2,
                cycles_max: 2,
                n_inputs: 0,
                fingerprint: fp,
                provenance: Provenance::new("x.bin"),
            })
            .unwrap();
        let hit = FragmentHit {
            id,
            insns: vec![0xa9, 0x42],
            len: 2,
            cycles_min: 2,
            cycles_max: 2,
            n_inputs: 0,
            n_outputs: 1,
            cluster_id: 0,
            sources: vec!["x.bin".to_string()],
        };
        // Two occurrences: one truncated (lower bound — never
        // sufficient), one with A live.
        store
            .insert_contexts(&[
                ContextRecord {
                    fragid: id,
                    filename: "x.bin".to_string(),
                    offset: 0,
                    live_syms: vec![Symbol::A],
                    live_classes: vec![],
                    truncated: true,
                },
                ContextRecord {
                    fragid: id,
                    filename: "x.bin".to_string(),
                    offset: 5,
                    live_syms: vec![Symbol::Zp(0x21)],
                    live_classes: vec![],
                    truncated: false,
                },
            ])
            .unwrap();
        // A is live only at the truncated occurrence → dropped.
        let out = apply_live_out(&store, vec![clone_hit(&hit)], &[Symbol::A]).unwrap();
        assert!(out.is_empty());
        // z21 is live at the kept occurrence → hit survives with
        // only that source.
        let out = apply_live_out(&store, vec![clone_hit(&hit)], &[Symbol::Zp(0x21)]).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].sources, vec!["x.bin".to_string()]);
        // A class covers concrete symbols in its range: replace
        // the covering context with an Indexed class entry.
        store
            .insert_contexts(&[ContextRecord {
                fragid: id,
                filename: "x.bin".to_string(),
                offset: 5,
                live_syms: vec![],
                live_classes: vec![LiveClass::Indexed(0x03)],
                truncated: false,
            }])
            .unwrap();
        let out = apply_live_out(
            &store,
            vec![clone_hit(&hit)],
            &[Symbol::IndexedAbs(0x03, 0x7f)],
        )
        .unwrap();
        assert_eq!(out.len(), 1, "class must cover its symbols");
        let out = apply_live_out(
            &store,
            vec![clone_hit(&hit)],
            &[Symbol::IndexedAbs(0x04, 0x00)],
        )
        .unwrap();
        assert!(out.is_empty(), "other pages must not be covered");
        // Missing contexts entirely: clear error.
        let mut store2 = Store::open_in_memory().unwrap();
        let (id2, _, _) = store2
            .insert_record(&FragmentRecord {
                insns: vec![0xea],
                cycles_min: 2,
                cycles_max: 2,
                n_inputs: 0,
                fingerprint: Fingerprint::new(),
                provenance: Provenance::new("y.bin"),
            })
            .unwrap();
        let bare = FragmentHit {
            id: id2,
            insns: vec![0xea],
            len: 1,
            cycles_min: 2,
            cycles_max: 2,
            n_inputs: 0,
            n_outputs: 0,
            cluster_id: 0,
            sources: vec!["y.bin".to_string()],
        };
        let err = match apply_live_out(&store2, vec![bare], &[Symbol::A]) {
            Ok(_) => panic!("expected error"),
            Err(e) => e,
        };
        assert!(err.contains("liveness"), "{err}");
    }

    fn clone_hit(h: &FragmentHit) -> FragmentHit {
        FragmentHit {
            id: h.id,
            insns: h.insns.clone(),
            len: h.len,
            cycles_min: h.cycles_min,
            cycles_max: h.cycles_max,
            n_inputs: h.n_inputs,
            n_outputs: h.n_outputs,
            cluster_id: h.cluster_id,
            sources: h.sources.clone(),
        }
    }
}
