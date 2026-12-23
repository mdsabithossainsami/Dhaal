//! Reads uBlock Origin's scriptlet source files as text and turns them into adblock-rust resources.
//! Nothing from those files is executed here.

use adblock::resources::{MimeType, PermissionMask, Resource, ResourceType};
use base64::{prelude::BASE64_STANDARD, Engine as _};
use regex::Regex;
use std::collections::{HashMap, HashSet};

/// Files of the uBlock repository that hold scriptlets, relative to `src/js`.
pub const EXTRA_SOURCES: [&str; 3] = ["arglist-parser.js", "jsonpath.js", "urlskip.js"];

/// Top-level functions and classes by name. uBlock's code style closes them with a `}` in column 0.
fn top_level_items(src: &str) -> HashMap<String, String> {
    let head = Regex::new(r"(?m)^(?:export )?((?:async )?function\*? (\w+)\(|class (\w+)\b)").unwrap();
    let mut out = HashMap::new();
    for c in head.captures_iter(src) {
        let name = c.get(2).or(c.get(3)).unwrap().as_str();
        let start = c.get(1).unwrap().start();
        // Private helpers of the module system itself are not scriptlets.
        if let Some(end) = src[start..].find("\n}") {
            out.insert(name.to_string(), src[start..start + end + 2].to_string());
        }
    }
    out
}

fn string_list(block: &str, key: &str) -> Vec<String> {
    let re = Regex::new(&format!(r"(?s)\b{key}:\s*\[(.*?)\]")).unwrap();
    let Some(c) = re.captures(block) else { return vec![] };
    c[1].split(',')
        .map(|s| s.split("//").next().unwrap_or("").trim().trim_matches(['\'', '"']).to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

pub fn parse_ubo<'a>(files: impl IntoIterator<Item = &'a str>) -> Vec<Resource> {
    let files: Vec<String> = files.into_iter().map(|f| f.replace("\r\n", "\n")).collect();
    let mut items = HashMap::new();
    for f in &files {
        items.extend(top_level_items(f));
    }

    let call = Regex::new(r"(?ms)^(?:registerScriptlet\(\s*(\w+)\s*,|builtinScriptlets\.push\()\s*\{(.*?)^\}\);").unwrap();
    let name_re = Regex::new(r#"\bname:\s*['"]([^'"]+)['"]"#).unwrap();
    let fn_re = Regex::new(r"\bfn:\s*(\w+)").unwrap();

    struct Reg { name: String, ident: String, aliases: Vec<String>, deps: Vec<String>, trusted: bool }
    let mut regs = vec![];
    for f in &files {
        for c in call.captures_iter(f) {
            let block = &c[2];
            let Some(name) = name_re.captures(block).map(|m| m[1].to_string()) else { continue };
            let ident = match c.get(1) {
                Some(m) => m.as_str().to_string(),
                None => match fn_re.captures(block) { Some(m) => m[1].to_string(), None => continue },
            };
            regs.push(Reg {
                name, ident,
                aliases: string_list(block, "aliases"),
                deps: string_list(block, "dependencies"),
                trusted: block.contains("requiresTrust: true"),
            });
        }
    }
    let by_ident: HashMap<&str, &str> = regs.iter().map(|r| (r.ident.as_str(), r.name.as_str())).collect();
    let names: HashSet<&str> = regs.iter().map(|r| r.name.as_str()).collect();

    regs.iter()
        .filter_map(|r| {
            let body = items.get(&r.ident)?;
            let deps: Vec<String> = r.deps.iter()
                .map(|d| if names.contains(d.as_str()) { d.clone() } else { by_ident.get(d.as_str()).unwrap_or(&d.as_str()).to_string() })
                .collect();
            if deps.iter().any(|d| !names.contains(d.as_str())) { return None; }
            Some(Resource {
                name: r.name.clone(),
                aliases: r.aliases.clone(),
                kind: ResourceType::Mime(if r.name.ends_with(".fn") { MimeType::FnJavascript } else { MimeType::ApplicationJavascript }),
                content: BASE64_STANDARD.encode(body),
                dependencies: deps,
                // Bit 0: only lists we trust (uBlock's and Brave's own) may use it.
                permission: PermissionMask::from_bits(r.trusted as u8),
            })
        })
        .collect()
}

/// `redirect-resources.js` lists the harmless stand-ins that replace blocked files: (file, aliases).
pub fn parse_redirects(src: &str) -> Vec<(String, Vec<String>)> {
    let entry = Regex::new(r"(?ms)^\s{4}\[ '([^']+)', \{(.*?)\} \],").unwrap();
    let one = Regex::new(r"alias:\s*'([^']+)'").unwrap();
    entry.captures_iter(src)
        .map(|c| {
            let mut aliases = string_list(&c[2], "alias");
            if aliases.is_empty() { aliases.extend(one.captures(&c[2]).map(|m| m[1].to_string())); }
            (c[1].to_string(), aliases)
        })
        .collect()
}

pub fn redirect_resource(name: &str, aliases: Vec<String>, bytes: &[u8]) -> Resource {
    let kind = if name.contains('.') { MimeType::from_extension(name) } else { MimeType::TextPlain };
    Resource { name: name.into(), aliases, kind: ResourceType::Mime(kind), content: BASE64_STANDARD.encode(bytes), dependencies: vec![], permission: Default::default() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_both_ways_of_declaring() {
        let src = "import { x } from './base.js';\nfunction aFn(a) {\n    if (a) {\n        go();\n    }\n}\nregisterScriptlet(aFn , {\n    name: 'a.fn',\n    dependencies: [\n        Tool, // note\n    ],\n});\nexport class Tool {\n    run() {}\n}\nregisterScriptlet(Tool, {\n    name: 'tool.fn',\n});\nbuiltinScriptlets.push({\n    name: 'trusted-b.js',\n    requiresTrust: true,\n    aliases: [ 'b.js' ],\n    fn: b,\n    dependencies: [\n        'a.fn',\n    ],\n});\nfunction b() {\n    aFn();\n}\n";
        let r = parse_ubo([src]);
        assert_eq!(r.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), ["a.fn", "tool.fn", "trusted-b.js"]);
        assert_eq!(r[0].dependencies, ["tool.fn"]);
        assert_eq!((r[2].aliases[0].as_str(), r[2].permission.to_bits()), ("b.js", 1));
        assert_eq!(BASE64_STANDARD.decode(&r[0].content).unwrap(), b"function aFn(a) {\n    if (a) {\n        go();\n    }\n}");
    }

}
