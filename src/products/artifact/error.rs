//! What can go wrong while building the artifact; the pipeline tells which are compiler bugs.

use crate::language::declarations::LayoutError;

#[derive(Debug)]
pub(crate) enum Error {
    Layout(LayoutError),
    Serialize { message: String },
    UnknownCodeHashName { name: String },
    UnassignedTapscriptGroups,
}

impl From<LayoutError> for Error {
    fn from(error: LayoutError) -> Self {
        Error::Layout(error)
    }
}
