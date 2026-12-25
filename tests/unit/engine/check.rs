use super::*;
use crate::engine::{Architecture, DetectionEvidence};

fn evidence(files: &[&str]) -> DetectionEvidence {
    DetectionEvidence::new(Architecture::X64, files.iter().copied())
}

#[test]
fn parse_classifies_literal_and_glob_shapes() {
    assert_eq!(
        FileEvidence::parse("suika.exe"),
        FileEvidence::Literal("suika.exe")
    );
    assert_eq!(
        FileEvidence::parse("conf/config.txt"),
        FileEvidence::Literal("conf/config.txt")
    );
    assert_eq!(
        FileEvidence::parse("obb\\pack.bin"),
        FileEvidence::Literal("obb\\pack.bin")
    );
    assert_eq!(
        FileEvidence::parse("*.xp3"),
        FileEvidence::Glob {
            directory: None,
            prefix: "",
            suffix: ".xp3"
        }
    );
    assert_eq!(
        FileEvidence::parse("data\\pack\\*.cpz"),
        FileEvidence::Glob {
            directory: Some("data\\pack"),
            prefix: "",
            suffix: ".cpz"
        }
    );

    assert_eq!(
        FileEvidence::parse("bgi.*"),
        FileEvidence::Glob {
            directory: None,
            prefix: "bgi.",
            suffix: ""
        }
    );
    assert_eq!(
        FileEvidence::parse("piyolx\\*"),
        FileEvidence::Glob {
            directory: Some("piyolx"),
            prefix: "",
            suffix: ""
        }
    );
}

#[test]
fn literal_matches_exact_path_ci_with_separator_normalization() {
    let target = FileEvidence::parse("conf/config.txt");
    assert!(target.matches("conf/config.txt"));
    assert!(target.matches("conf\\config.txt"));
    assert!(target.matches("CONF/Config.TXT"));
    assert!(!target.matches("x/conf/config.txt"));
    assert!(!target.matches("conf/config.txt.bak"));
}

#[test]
fn literal_matches_backslash_pattern() {
    let target = FileEvidence::parse("obb\\pack.bin");
    assert!(target.matches("obb/pack.bin"));
    assert!(target.matches("obb\\PACK.BIN"));
    assert!(!target.matches("obb/pack.bin/extra"));
    assert!(!target.matches("pack.bin"));
}

#[test]
fn root_glob_matches_only_game_root() {
    let target = FileEvidence::parse("*.pfs");
    assert!(target.matches("game.pfs"));
    assert!(target.matches("GAME.PFS"));
    assert!(!target.matches("data/game.pfs"));
    assert!(!target.matches("game.pfs.bak"));
}

#[test]
fn directory_glob_requires_exact_component_count() {
    let target = FileEvidence::parse("data\\pack\\*.cpz");
    assert!(target.matches("data/pack/a.cpz"));
    assert!(!target.matches("data/pack/Sub/Dir.cpz"));
    assert!(!target.matches("pack/a.cpz"));
    assert!(!target.matches("x/data/pack/a.cpz"));
    assert!(!target.matches("data/pack/a.cpz.bak"));
    assert!(!target.matches("data/pack.txt"));
}

#[test]
fn dir_any_requires_non_empty_child() {
    let target = FileEvidence::parse("piyolx\\*");
    assert!(target.matches("piyolx/anything.dat"));
    assert!(target.matches("piyolx/a"));
    assert!(!target.matches("piyolx"));
    assert!(!target.matches("piyolx/"));
    assert!(!target.matches("other/anything.dat"));
    assert!(!target.matches("piyolx/nested/anything.dat"));
}

#[test]
fn prefix_suffix_glob_matches_yox_shapes() {
    let target = FileEvidence::parse("base/*.dat");
    assert!(target.matches("base/game.DAT"));
    assert!(target.matches("base/readme.dat"));
    assert!(!target.matches("base/readme.txt"));
    assert!(!target.matches("base/game.dat.bak"));
    assert!(!target.matches("other/game.dat"));
    assert!(!target.matches("base/nested/game.dat"));
    assert!(!target.matches("C:/game/base/game.dat"));
}

#[test]
fn star_matches_zero_chars_but_never_an_empty_name() {
    let target = FileEvidence::parse("data*.arc");
    assert!(target.matches("data.arc"));
    assert!(target.matches("data1.arc"));
    assert!(!target.matches("arc"));
    assert!(!target.matches("data"));
    assert!(!target.matches("data.arc.bak"));

    let dir_any = FileEvidence::parse("piyolx\\*");
    assert!(!dir_any.matches("piyolx/"));
    assert!(dir_any.matches("piyolx/a"));
}

#[test]
fn dot_before_star_is_literal() {
    let target = FileEvidence::parse("bgi.*");
    assert!(target.matches("bgi.dat"));
    assert!(target.matches("bgi.."));
    assert!(!target.matches("bgi"));
    assert!(!target.matches("bgix.dat"));
    assert!(!target.matches("bgi"));
}

#[test]
fn check_dispatches_all_six_kinds() {
    let input = evidence(&["obb/pack.bin", "game.xp3", "data/chip1.arc"]);

    assert!(check(&CheckBy::AllTrue, &input));

    assert!(check(&CheckBy::file("obb\\pack.bin"), &input));
    assert!(!check(&CheckBy::file("missing\\pack.bin"), &input));

    let any = CheckBy::FileAny(&["data\\*.cpk", "*.xp3"]);
    assert!(check(&any, &input));
    let any_miss = CheckBy::FileAny(&["data\\*.cpk", "*.mpk"]);
    assert!(!check(&any_miss, &input));

    let all = CheckBy::FileAll(&["obb\\pack.bin", "erc_nospfx.dll"]);
    assert!(!check(&all, &input));
    let all_two = CheckBy::FileAll(&["obb\\pack.bin", "game.xp3"]);
    assert!(check(&all_two, &input));

    assert!(!check(&CheckBy::ResourceStr("TVP(KIRIKIRI)"), &input));

    let custom = CheckBy::custom(|input| {
        check_file_any(
            input,
            &[
                FileEvidence::parse("data\\*.cpk"),
                FileEvidence::parse("game.xp3"),
            ],
        ) || check_file_all(
            input,
            &[
                FileEvidence::parse("obb\\pack.bin"),
                FileEvidence::parse("erc_nospfx.dll"),
            ],
        )
    });
    assert!(check(&custom, &input));

    let never = CheckBy::custom(|_| false);
    assert!(!check(&never, &input));
}

#[test]
fn resource_string_matches_utf16le_case_sensitively() {
    let mut bytes = vec![0xaa, 0xbb, 0xcc];
    for unit in "TVP(KIRIKIRI)".encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes.extend_from_slice(&[0xdd, 0xee]);
    let input = evidence(&[]).with_resource_bytes(bytes);

    assert!(check(&CheckBy::ResourceStr("TVP(KIRIKIRI)"), &input));
    assert!(!check(&CheckBy::ResourceStr("tvp(kirikiri)"), &input));
    assert!(!check(&CheckBy::ResourceStr(""), &input));
}

#[test]
fn check_by_consts_store_original_pattern_strings() {
    const CHECK: CheckBy = CheckBy::FileAny(&["suika.exe", "conf/config.txt"]);
    let input = evidence(&["suika.exe"]);
    assert!(check(&CHECK, &input));
    let both = evidence(&["suika.exe", "conf/config.txt"]);
    assert!(check(&CHECK, &both));
    let neither = evidence(&["game.exe"]);
    assert!(!check(&CHECK, &neither));

    const ALL_TRUE: CheckBy = CheckBy::all_true();
    assert!(check(&ALL_TRUE, &neither));
}

#[test]
fn string_file_info_matches_substring_of_values_only() {
    let input = evidence(&[])
        .with_string_file_info(["TEANAM Engine 1.0", "Other"])
        .with_resource_strings(["ONLYRES"]);

    assert!(check(&CheckBy::StringFileInfo("TEANAM"), &input));
    assert!(check(&CheckBy::StringFileInfo("Other"), &input));
    assert!(!check(&CheckBy::StringFileInfo("teanam"), &input));
    assert!(!check(&CheckBy::StringFileInfo("ONLYRES"), &input));
    assert!(!check(&CheckBy::StringFileInfo(""), &input));
    assert!(!check(&CheckBy::StringFileInfo("TEANAM"), &evidence(&[])));
}

fn version_node(key: &str, value: &[u16], is_text: bool, children: &[Vec<u8>]) -> Vec<u8> {
    fn align4(bytes: &mut Vec<u8>) {
        while !bytes.len().is_multiple_of(4) {
            bytes.push(0);
        }
    }
    let mut node = vec![0u8; 6];
    for unit in key.encode_utf16().chain([0]) {
        node.extend_from_slice(&unit.to_le_bytes());
    }
    align4(&mut node);
    for unit in value {
        node.extend_from_slice(&unit.to_le_bytes());
    }
    align4(&mut node);
    for child in children {
        node.extend_from_slice(child);
        align4(&mut node);
    }
    let length = node.len() as u16;
    node[0..2].copy_from_slice(&length.to_le_bytes());
    node[2..4].copy_from_slice(&(value.len() as u16).to_le_bytes());
    node[4..6].copy_from_slice(&u16::from(is_text).to_le_bytes());
    node
}

fn string_node(key: &str, value: &str) -> Vec<u8> {
    let units: Vec<u16> = value.encode_utf16().chain([0]).collect();
    version_node(key, &units, true, &[])
}

#[test]
fn string_file_info_values_collects_every_language_table() {
    let table1 = version_node(
        "041103A4",
        &[],
        true,
        &[
            string_node("CompanyName", "PANDA HOUSE"),
            string_node("Empty", ""),
        ],
    );
    let table2 = version_node(
        "040904B0",
        &[],
        true,
        &[string_node("ProductName", "Monochrome")],
    );
    let file_info = version_node("StringFileInfo", &[], true, &[table1, table2]);
    let root = version_node("VS_VERSION_INFO", &[], false, &[file_info]);
    let mut words = vec![0u32; root.len().div_ceil(4)];
    let bytes: &mut [u8] =
        unsafe { std::slice::from_raw_parts_mut(words.as_mut_ptr().cast::<u8>(), words.len() * 4) };
    bytes[..root.len()].copy_from_slice(&root);

    let values = string_file_info_values(&bytes[..root.len()]);
    assert_eq!(values, ["PANDA HOUSE", "Monochrome"]);
    assert!(string_file_info_values(&[]).is_empty());
}
