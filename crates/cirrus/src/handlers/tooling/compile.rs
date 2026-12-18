//! Wire types for `tooling/apexCompileResults`.
//
// Wire-shape provenance: every field below is named and typed on the
// "Retrieve Compilation Results for Invalid Apex with the apexCompileResults
// Resource" page of the Tooling API Developer Guide (Winter '27, API 68.0):
// https://developer.salesforce.com/docs/platform/api-tooling/guide/intro-rest-resources-recompile-invalid-apex.html
// The tests use that page's two example response bodies verbatim.

use super::null_as_default;
use serde::{Deserialize, Serialize};

/// Response of [`ToolingHandler::apex_compile_results`](super::ToolingHandler::apex_compile_results).
///
/// `results` lists only the Apex classes and triggers that still fail to
/// compile; a class that compiled, or compiled with warnings alone, does
/// not appear. On [`ApexCompileStatus::Ok`] the list is empty.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApexCompileResults {
    /// Outcome of the whole recompilation.
    pub status: ApexCompileStatus,
    /// One entry per class or trigger that failed to compile.
    #[serde(default, deserialize_with = "null_as_default")]
    pub results: Vec<ApexCompileResult>,
}

/// Operation-level outcome of an `apexCompileResults` call.
///
/// Marked `#[non_exhaustive]` so a status Salesforce adds later can be
/// named in a minor release; a literal this version does not know
/// deserializes as [`Unknown`](Self::Unknown). Match it with a wildcard
/// arm:
///
/// ```
/// use cirrus::ApexCompileStatus;
///
/// fn all_compiled(status: ApexCompileStatus) -> bool {
///     match status {
///         ApexCompileStatus::Ok => true,
///         _ => false,
///     }
/// }
/// assert!(all_compiled(ApexCompileStatus::Ok));
/// ```
///
/// Naming every variant, `Unknown` included, does not compile outside
/// this crate:
///
/// ```compile_fail
/// use cirrus::ApexCompileStatus;
///
/// fn all_compiled(status: ApexCompileStatus) -> bool {
///     match status {
///         ApexCompileStatus::Ok => true,
///         ApexCompileStatus::PartialFailure | ApexCompileStatus::Unknown => false,
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ApexCompileStatus {
    /// Every invalid class and trigger compiled, or none needed
    /// recompiling.
    #[serde(rename = "OK")]
    Ok,
    /// At least one invalid class or trigger failed to compile.
    #[serde(rename = "PARTIAL_FAILURE")]
    PartialFailure,
    /// A status this version of the crate does not recognize.
    #[serde(other)]
    Unknown,
}

/// Compilation outcome of one Apex class or trigger that failed to
/// compile.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApexCompileResult {
    /// Developer name of the class or trigger.
    pub name: String,
    /// Namespace of the class or trigger; empty for the default
    /// namespace.
    #[serde(default, deserialize_with = "null_as_default")]
    pub namespace: String,
    /// `false` when at least one compilation error is present. Entries
    /// in this list are failures, so this is `false` in practice.
    pub success: bool,
    /// Compilation errors.
    #[serde(default, deserialize_with = "null_as_default")]
    pub problems: Vec<ApexCompileProblem>,
    /// Compilation warnings, reported only alongside errors.
    #[serde(default, deserialize_with = "null_as_default")]
    pub warnings: Vec<ApexCompileProblem>,
}

/// One compilation error or warning.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApexCompileProblem {
    /// Source line, or `0` when no line applies.
    pub line: u32,
    /// Source column, or `0` when no column applies.
    pub column: u32,
    /// Description of the error or warning.
    pub message: String,
}
