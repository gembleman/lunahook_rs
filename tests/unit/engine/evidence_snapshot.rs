use super::*;

fn snapshot() -> ProcessEvidenceSnapshot {
    ProcessEvidenceSnapshot::new(
        DetectionEvidence::new(Architecture::X64, ["game.exe"]),
        ScanEvidence::new(Architecture::X64, []),
        ExportEvidence::new(
            Architecture::X64,
            [ExportSymbol::new("User32.DLL", "DrawTextW", 0x1234)],
        ),
    )
}

#[test]
fn export_query_uses_windows_and_c_name_rules() {
    let evidence = snapshot();

    assert_eq!(
        evidence.export_address("user32.dll", "DrawTextW"),
        Some(0x1234)
    );
    assert_eq!(evidence.export_address("user32.dll", "DRAWTEXTW"), None);
}

#[test]
fn export_catalog_resolves_in_declared_order_and_keeps_missing_entries() {
    let evidence = snapshot();
    let resolved = evidence.resolve_exports(&[
        ("USER32.dll", "Missing"),
        ("user32.dll", "DrawTextW"),
        ("user32.dll", "DRAWTEXTW"),
    ]);

    assert_eq!(resolved.as_slice(), &[None, Some(0x1234), None]);
    assert_eq!(resolved.get(1), Some(0x1234));
    assert_eq!(resolved.get(99), None);
}
