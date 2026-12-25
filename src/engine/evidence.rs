use super::DetectionInput;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileGlob {
    pub directory: Option<&'static str>,
    pub prefix: &'static str,
    pub suffix: &'static str,
}

impl FileGlob {
    pub const fn yox() -> Self {
        Self {
            directory: Some("base"),
            prefix: "",
            suffix: ".dat",
        }
    }

    pub const fn typemoon() -> Self {
        Self {
            directory: None,
            prefix: "data",
            suffix: ".hfa",
        }
    }

    pub const fn kirikiri() -> Self {
        Self {
            directory: None,
            prefix: "",
            suffix: ".xp3",
        }
    }

    fn matches(self, path: &str) -> bool {
        let normalized = path.replace('\\', "/");
        let mut parts = normalized.split('/');
        let Some(first) = parts.next() else {
            return false;
        };
        let name = match self.directory {
            Some(directory) => {
                if !first.eq_ignore_ascii_case(directory) {
                    return false;
                }
                let Some(name) = parts.next() else {
                    return false;
                };
                name
            }
            None => first,
        };
        if parts.next().is_some() {
            return false;
        }
        name.len() > self.prefix.len() + self.suffix.len()
            && name
                .get(..self.prefix.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(self.prefix))
            && name
                .get(name.len() - self.suffix.len()..)
                .is_some_and(|s| s.eq_ignore_ascii_case(self.suffix))
    }

    pub fn matches_any(self, input: &dyn DetectionInput) -> bool {
        input.files().iter().any(|path| self.matches(path))
    }
}
#[cfg(test)]
#[path = "../../tests/unit/engine/evidence.rs"]
mod tests;
