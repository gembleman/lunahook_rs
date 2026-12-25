use super::DetectionInput;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileEvidence {
    Literal(&'static str),

    Glob {
        directory: Option<&'static str>,
        prefix: &'static str,
        suffix: &'static str,
    },
}

impl FileEvidence {
    pub fn parse(pattern: &'static str) -> Self {
        let bytes = pattern.as_bytes();
        let mut last_separator = None;
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'/' || bytes[i] == b'\\' {
                last_separator = Some(i);
            }
            i += 1;
        }
        let (directory, name) = match last_separator {
            Some(index) => (Some(&pattern[..index]), &pattern[index + 1..]),
            None => (None, pattern),
        };
        let name_bytes = name.as_bytes();
        let mut star = None;
        let mut j = 0;
        while j < name_bytes.len() {
            if name_bytes[j] == b'*' {
                star = Some(j);
                break;
            }
            j += 1;
        }
        match star {
            Some(index) => Self::Glob {
                directory,
                prefix: &name[..index],
                suffix: &name[index + 1..],
            },
            None => Self::Literal(pattern),
        }
    }

    fn matches(self, path: &str) -> bool {
        let normalized = path.replace('\\', "/");
        match self {
            Self::Literal(pattern) => {
                let pattern = pattern.replace('\\', "/");
                normalized.eq_ignore_ascii_case(&pattern)
            }
            Self::Glob {
                directory,
                prefix,
                suffix,
            } => {
                let components: Vec<&str> = normalized.split('/').collect();
                let depth = match directory {
                    Some(dir) => dir.replace('\\', "/").split('/').count(),
                    None => 0,
                };
                if components.len() != depth + 1 {
                    return false;
                }
                if let Some(directory) = directory {
                    for (index, expected) in directory.replace('\\', "/").split('/').enumerate() {
                        if !expected.eq_ignore_ascii_case(components[index]) {
                            return false;
                        }
                    }
                }
                let name = components[depth];
                if name.is_empty() || name.len() < prefix.len() + suffix.len() {
                    return false;
                }
                let starts_with = name
                    .get(..prefix.len())
                    .is_some_and(|p| p.eq_ignore_ascii_case(prefix));
                let ends_with = name
                    .len()
                    .checked_sub(suffix.len())
                    .and_then(|start| name.get(start..))
                    .is_some_and(|s| s.eq_ignore_ascii_case(suffix));
                starts_with && ends_with
            }
        }
    }

    pub fn matches_any(self, input: &dyn DetectionInput) -> bool {
        input.files().iter().any(|path| self.matches(path))
    }
}

pub fn check_file_any(input: &dyn DetectionInput, patterns: &[FileEvidence]) -> bool {
    patterns.iter().any(|pattern| pattern.matches_any(input))
}

pub fn check_file_all(input: &dyn DetectionInput, patterns: &[FileEvidence]) -> bool {
    patterns.iter().all(|pattern| pattern.matches_any(input))
}

pub type CustomCheck = fn(input: &dyn DetectionInput) -> bool;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(unpredictable_function_pointer_comparisons)]
pub enum CheckBy {
    AllTrue,

    File(&'static str),

    FileAll(&'static [&'static str]),

    FileAny(&'static [&'static str]),

    ResourceStr(&'static str),

    StringFileInfo(&'static str),

    Custom(CustomCheck),
}

impl CheckBy {
    pub const fn all_true() -> Self {
        Self::AllTrue
    }

    pub const fn file(pattern: &'static str) -> Self {
        Self::File(pattern)
    }

    pub const fn custom(check: CustomCheck) -> Self {
        Self::Custom(check)
    }
}

pub fn check(check_by: &CheckBy, input: &dyn DetectionInput) -> bool {
    match check_by {
        CheckBy::AllTrue => true,
        CheckBy::File(pattern) => FileEvidence::parse(pattern).matches_any(input),
        CheckBy::FileAll(list) => list
            .iter()
            .all(|pattern| FileEvidence::parse(pattern).matches_any(input)),
        CheckBy::FileAny(list) => list
            .iter()
            .any(|pattern| FileEvidence::parse(pattern).matches_any(input)),
        CheckBy::ResourceStr(text) => resource_contains(input, text),
        CheckBy::StringFileInfo(text) => string_file_info_contains(input, text),
        CheckBy::Custom(fun) => fun(input),
    }
}

pub fn resource_contains(input: &dyn DetectionInput, text: &str) -> bool {
    if text.is_empty() {
        return false;
    }
    let mut needle = Vec::with_capacity(text.len() * 2);
    for unit in text.encode_utf16() {
        needle.extend_from_slice(&unit.to_le_bytes());
    }
    memchr::memmem::find(input.resource_bytes(), &needle).is_some()
}

pub fn string_file_info_contains(input: &dyn DetectionInput, text: &str) -> bool {
    !text.is_empty()
        && input
            .string_file_info()
            .iter()
            .any(|value| value.contains(text))
}

pub fn string_file_info_values(bytes: &[u8]) -> Vec<String> {
    use pelite::resources::version_info::{VersionInfo, Visit};

    struct Collect(Vec<String>);
    impl<'a> Visit<'a> for Collect {
        fn string(&mut self, _key: &'a [u16], value: &'a [u16]) {
            if !value.is_empty() {
                self.0.push(String::from_utf16_lossy(value));
            }
        }
    }

    let Ok(info) = VersionInfo::try_from(bytes) else {
        return Vec::new();
    };
    let mut collect = Collect(Vec::new());
    info.visit(&mut collect);
    collect.0
}

#[cfg(test)]
#[path = "../../tests/unit/engine/check.rs"]
mod tests;
