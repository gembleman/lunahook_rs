use super::*;

#[cfg(windows)]
pub(super) fn try_attach_kirikiri32(
    session: &HostSession,
    detection: &dyn crate::engine::DetectionInput,
    attach: &super::evidence::SessionAttach<'_>,
) -> bool {
    use crate::engine::pipeline::MemoryReader;
    use crate::install::ProcessMemoryReader;
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;

    if !crate::engine::kirikiri::kirikiri_custom_check(detection) {
        return false;
    }

    let mut attached = crate::engine::kirikiri32::attach_text_hooks(
        || try_attach_text_render(attach),
        || try_attach_kagparser(attach),
        || try_attach_layer_ex_draw(attach),
    );

    let evidence = super::evidence::live_scan_evidence(Architecture::X86);

    for found in crate::engine::kirikiri32::discover_embed_krkrz(&evidence) {
        let candidate = crate::engine::config::HookCandidate {
            address: found.address,
            config: found.config,
        };
        let address = candidate.address;
        match attach.attach(&candidate) {
            Ok(_) => {
                attached = true;
                attach.log(&format!("kirikiri32: EmbedKrkrZ attached at {address:#x}"));
            }
            Err(error) => attach.log(&format!(
                "kirikiri32: EmbedKrkrZ failed at {address:#x}: {error}"
            )),
        }
    }

    for found in crate::engine::kirikiri32::discover_embed_krkr2(&evidence) {
        let candidate = crate::engine::config::HookCandidate {
            address: found.address,
            config: found.config,
        };
        let address = candidate.address;
        match attach.attach(&candidate) {
            Ok(_) => {
                attached = true;
                attach.log(&format!("kirikiri32: EmbedKrkr2 attached at {address:#x}"));
            }
            Err(error) => attach.log(&format!(
                "kirikiri32: EmbedKrkr2 failed at {address:#x}: {error}"
            )),
        }
    }

    if let Some(found) = crate::engine::kirikiri32::discover_kirikiri_zx(&evidence) {
        let candidate = crate::engine::config::HookCandidate {
            address: found.address,
            config: found.config,
        };
        let address = candidate.address;
        match attach.attach(&candidate) {
            Ok(_) => {
                attached = true;
                attach.log(&format!("kirikiri32: KiriKiriZX attached at {address:#x}"));
            }
            Err(error) => attach.log(&format!(
                "kirikiri32: KiriKiriZX failed at {address:#x}: {error}"
            )),
        }
    }

    let mut z_hook_attached = false;
    if let Some(found) = crate::engine::kirikiri32::discover_kirikiri_z2(&evidence) {
        let candidate = crate::engine::config::HookCandidate {
            address: found.address,
            config: found.config,
        };
        let address = candidate.address;
        match attach.attach(&candidate) {
            Ok(_) => {
                attached = true;
                z_hook_attached = true;
                attach.log(&format!("kirikiri32: KiriKiriZ attached at {address:#x}"));
            }
            Err(error) => attach.log(&format!(
                "kirikiri32: KiriKiriZ failed at {address:#x}: {error}"
            )),
        }
    }

    let gdi_units: Vec<u16> = "gdi32.dll".encode_utf16().collect();
    let glyph = session
        .modules
        .function_address(&gdi_units, kirikiri32_gliph_symbol().as_bytes());
    let extent = session
        .modules
        .function_address(&gdi_units, kirikiri32_extent_symbol().as_bytes());
    if !z_hook_attached
        && let Some(glyph) = glyph
        && let Some(found) =
            crate::engine::kirikiri32::discover_kirikiri_z1_trigger(&evidence, glyph)
    {
        let candidate = crate::engine::config::HookCandidate {
            address: found.address,
            config: found.config,
        };
        let address = candidate.address;
        crate::engine::kirikiri32::arm_kirikiri_z1_trigger(address);
        match attach.attach(&candidate) {
            Ok(_) => {
                attached = true;
                attach.log(&format!(
                    "kirikiri32: KiriKiriZ trigger attached at {address:#x}"
                ));
            }
            Err(error) => {
                crate::install::disarm_trigger(address);
                attach.log(&format!(
                    "kirikiri32: KiriKiriZ trigger failed at {address:#x}: {error}"
                ));
            }
        }
    }

    if let Some(found) = crate::engine::kirikiri32::discover_krkrz2(&evidence) {
        let candidate = crate::engine::config::HookCandidate {
            address: found.address,
            config: found.config,
        };
        let address = candidate.address;
        match attach.attach(&candidate) {
            Ok(_) => {
                attached = true;
                attach.log(&format!("kirikiri32: krkrz2 attached at {address:#x}"));
            }
            Err(error) => attach.log(&format!(
                "kirikiri32: krkrz2 failed at {address:#x}: {error}"
            )),
        }
    }

    for candidate in kirikiri32_krkr2wcs_candidates(&evidence) {
        let address = candidate.address;
        match attach.attach(&candidate) {
            Ok(_) => {
                attached = true;
                attach.log(&format!("kirikiri32: Krkr2wcs attached at {address:#x}"));
            }
            Err(error) => attach.log(&format!(
                "kirikiri32: Krkr2wcs failed at {address:#x}: {error}"
            )),
        }
    }

    if let (Some(glyph), Some(extent)) = (glyph, extent)
        && crate::discovery::query_module_limits(
            unsafe { GetModuleHandleW(std::ptr::null()) } as usize,
            0,
            crate::discovery::PageProtection::ReadOnly,
        )
        .is_ok()
    {
        let reader = ProcessMemoryReader;
        let slot_reader = |slot: usize| -> Option<u32> { MemoryReader::read_u32(&reader, slot) };

        let to_candidate = |c: crate::engine::kirikiri32::Kirikiri32Candidate| {
            crate::engine::config::HookCandidate {
                address: c.address,
                config: c.config,
            }
        };
        for range in evidence.ranges().iter().filter(|r| r.executable) {
            if let Some(found) = kirikiri32_discover1(range, glyph, &slot_reader) {
                let candidate = to_candidate(found);
                let addr = candidate.address;
                match attach.attach(&candidate) {
                    Ok(_) => {
                        attached = true;
                        attach.log(&format!("kirikiri32: KiriKiri1 attached at {addr:#x}"));
                    }
                    Err(error) => attach.log(&format!(
                        "kirikiri32: KiriKiri1 failed at {addr:#x}: {error}"
                    )),
                }
            }
            if let Some(found) = kirikiri32_discover2(range, extent, &slot_reader) {
                let candidate = to_candidate(found);
                let addr = candidate.address;
                match attach.attach(&candidate) {
                    Ok(_) => {
                        attached = true;
                        attach.log(&format!("kirikiri32: KiriKiri2 attached at {addr:#x}"));
                    }
                    Err(error) => attach.log(&format!(
                        "kirikiri32: KiriKiri2 failed at {addr:#x}: {error}"
                    )),
                }
            }
        }
    }

    attached
}

#[cfg(windows)]
fn try_attach_text_render(attach: &super::evidence::SessionAttach<'_>) -> bool {
    let Ok(module) = crate::discovery::loaded_module("textrender.dll") else {
        return false;
    };
    let Ok(memory_ranges) = module.ranges(false) else {
        return false;
    };
    let ranges = memory_ranges
        .into_iter()
        .filter_map(|range| {
            let bytes = range.read().ok()?;
            crate::engine::ScanRange::new(range.base(), bytes, range.is_executable())
        })
        .collect::<Vec<_>>();
    let Some(found) = crate::engine::kirikiri32::discover_text_render(&ranges) else {
        return false;
    };
    let candidate = crate::engine::config::HookCandidate {
        address: found.address,
        config: found.config,
    };
    let address = candidate.address;
    match attach.attach(&candidate) {
        Ok(_) => {
            attach.log(&format!("kirikiri32: TextRender attached at {address:#x}"));
            true
        }
        Err(error) => {
            attach.log(&format!(
                "kirikiri32: TextRender failed at {address:#x}: {error}"
            ));
            false
        }
    }
}

#[cfg(windows)]
fn kirikiri32_krkr2wcs_candidates(
    evidence: &crate::engine::ScanEvidence,
) -> Vec<crate::engine::config::HookCandidate> {
    match crate::engine::kirikiri32::discover_krkr2wcs(evidence) {
        crate::engine::DiscoveryResult::Found(candidates) => candidates,
        crate::engine::DiscoveryResult::NoMatch => Vec::new(),
        crate::engine::DiscoveryResult::Unsupported { .. } => Vec::new(),
    }
}

#[cfg(windows)]
fn module_scan_ranges(module_name: &str) -> Option<Vec<crate::engine::ScanRange>> {
    let module = crate::discovery::loaded_module(module_name).ok()?;
    let memory_ranges = module.ranges(false).ok()?;
    Some(
        memory_ranges
            .into_iter()
            .filter_map(|range| {
                let bytes = range.read().ok()?;
                crate::engine::ScanRange::new(range.base(), bytes, range.is_executable())
            })
            .collect(),
    )
}

#[cfg(windows)]
fn try_attach_layer_ex_draw(attach: &super::evidence::SessionAttach<'_>) -> bool {
    if Architecture::host() != Architecture::X86 {
        return false;
    }
    let Some(ranges) = module_scan_ranges("layerExDraw.dll") else {
        return false;
    };
    let Some(found) = crate::engine::kirikiri32::discover_layer_ex_draw(&ranges) else {
        return false;
    };
    let candidate = crate::engine::config::HookCandidate {
        address: found.address,
        config: found.config,
    };
    let address = candidate.address;
    match attach.attach(&candidate) {
        Ok(_) => {
            attach.log(&format!("kirikiri32: layerExDraw attached at {address:#x}"));
            true
        }
        Err(error) => {
            attach.log(&format!(
                "kirikiri32: layerExDraw failed at {address:#x}: {error}"
            ));
            false
        }
    }
}

#[cfg(windows)]
fn try_attach_kagparser(attach: &super::evidence::SessionAttach<'_>) -> bool {
    if Architecture::host() != Architecture::X86 {
        return false;
    }
    let mut attached = false;
    for module_name in ["KAGParser.dll", "ExtKAGParser.dll"] {
        let Some(ranges) = module_scan_ranges(module_name) else {
            continue;
        };
        let Some(found) = crate::engine::kirikiri32::discover_kagparser(module_name, &ranges)
        else {
            continue;
        };
        let candidate = crate::engine::config::HookCandidate {
            address: found.address,
            config: found.config,
        };
        let address = candidate.address;
        match attach.attach(&candidate) {
            Ok(_) => {
                attached = true;
                attach.log(&format!(
                    "kirikiri32: {module_name} attached at {address:#x}"
                ));
            }
            Err(error) => attach.log(&format!(
                "kirikiri32: {module_name} failed at {address:#x}: {error}"
            )),
        }
    }
    attached
}

#[cfg(windows)]
fn kirikiri32_gliph_symbol() -> &'static str {
    crate::engine::kirikiri32::GLYPH_W_SYMBOL
}

#[cfg(windows)]
fn kirikiri32_extent_symbol() -> &'static str {
    crate::engine::kirikiri32::EXTENT_SYMBOL
}

#[cfg(windows)]
fn kirikiri32_discover1(
    range: &crate::engine::ScanRange,
    glyph: usize,
    reader: &dyn Fn(usize) -> Option<u32>,
) -> Option<crate::engine::kirikiri32::Kirikiri32Candidate> {
    crate::engine::kirikiri32::discover_kirikiri1(range, glyph, reader)
}

#[cfg(windows)]
fn kirikiri32_discover2(
    range: &crate::engine::ScanRange,
    extent: usize,
    reader: &dyn Fn(usize) -> Option<u32>,
) -> Option<crate::engine::kirikiri32::Kirikiri32Candidate> {
    crate::engine::kirikiri32::discover_kirikiri2(range, extent, reader)
}
