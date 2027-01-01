use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub type Minimums = BTreeMap<String, u32>;

#[derive(Serialize)]
pub struct Component {
    pub name: String,
    generation: u32,
    vendor: String,
    package: String,
    version: String,
    minimum: Option<u32>,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_' | b'+'))
}

fn number(value: &str) -> Option<u32> {
    if !value.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

pub fn minimums(args: &[String]) -> Result<Minimums, String> {
    let mut rules = Minimums::new();
    for arg in args {
        let (name, value) = arg.split_once('=').ok_or("expected SBAT NAME=GENERATION")?;
        let generation = number(value).ok_or("invalid SBAT generation")?;
        if !valid_name(name) || rules.insert(name.to_owned(), generation).is_some() {
            return Err("invalid or duplicate SBAT component".into());
        }
    }
    Ok(rules)
}

pub fn parse(data: &[u8]) -> Result<Vec<Component>, &'static str> {
    if data.len() > 65536 {
        return Err("SBAT section exceeds 64 KiB");
    }
    let text = std::str::from_utf8(data)
        .map_err(|_| "invalid SBAT text")?
        .trim_end_matches('\0');
    let mut result = Vec::new();
    let mut names = BTreeSet::new();
    for line in text.lines() {
        if line.len() > 2048 || result.len() >= 128 || line.chars().any(char::is_control) {
            return Err("unsupported SBAT row or table size");
        }
        let fields: Vec<_> = line.split(',').collect();
        let [name, generation, vendor, package, version, _url] = fields.as_slice() else {
            return Err("expected six SBAT fields");
        };
        if !valid_name(name) || !names.insert(*name) {
            return Err("invalid or duplicate SBAT component");
        }
        let generation = number(generation).ok_or("invalid SBAT generation")?;
        if result.is_empty() && (*name != "sbat" || generation != 1) {
            return Err("unsupported SBAT header");
        }
        result.push(Component {
            name: name.to_string(),
            generation,
            vendor: vendor.to_string(),
            package: package.to_string(),
            version: version.to_string(),
            minimum: None,
        });
    }
    if result.is_empty() {
        return Err("empty SBAT section");
    }
    Ok(result)
}

pub fn evaluate(components: &mut [Component], rules: &Minimums) -> (bool, Vec<String>) {
    let mut below = false;
    for component in components.iter_mut() {
        component.minimum = rules.get(&component.name).copied();
        below |= component
            .minimum
            .is_some_and(|min| component.generation < min);
    }
    let missing = rules
        .keys()
        .filter(|name| !components.iter().any(|c| c.name == name.as_str()))
        .cloned()
        .collect();
    (below, missing)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_product_and_global_generations_separately() {
        let mut parts =
            parse(b"sbat,1,format,sbat,1,\r\nloader,4,Lab,p,2,\r\nloader.lab,3,Lab,p,2,\n\0\0")
                .unwrap();
        let policy =
            minimums(&["loader=4".into(), "loader.lab=5".into(), "other=1".into()]).unwrap();
        assert_eq!(evaluate(&mut parts, &policy), (true, vec!["other".into()]));
        assert_eq!(parts[1].minimum, Some(4));
        assert_eq!(parts[2].minimum, Some(5));
    }

    #[test]
    fn rejects_ambiguous_or_unsupported_rows() {
        for sample in [
            "",
            "sbat,2,a,b,c,d",
            "sbat,1,a,b,c",
            "sbat,1,a,b,c,d\nsbat,1,a,b,c,d",
            "sbat,1,a,b,c,d\nx,-1,a,b,c,d",
            "sbat,1,a,b,\0,c",
        ] {
            assert!(parse(sample.as_bytes()).is_err());
        }
        assert!(parse(&[0; 65537]).is_err());
        assert!(minimums(&["a=1".into(), "a=2".into()]).is_err());
    }
}
