// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_openid4vp_dcql::QueryId;
use reallyme_openid4vp_formats::mdoc::{self, MdocFormatError, MdocFormatErrorReason};

use crate::WalletAuthorizationRequest;

pub use reallyme_openid4vp_formats::mdoc::{SelectedMdlDisclosures, VerifiedMdoc};

/// Select mDL identifiers using the OpenID4VP editor's draft age selection rule.
///
/// Call this only when the wallet profile permits an alternate signed age
/// element. A successful selection, including an empty one, is an explicit selection
/// for the mdoc DeviceResponse builder. The caller must authorize disclosure of
/// the returned identifiers and use the same verified credential to present.
pub fn select_mdl_disclosures(
    request: &impl WalletAuthorizationRequest,
    query_id: &QueryId,
    credential: &VerifiedMdoc,
) -> Result<Option<SelectedMdlDisclosures>, MdocFormatError> {
    let query = request
        .request()
        .dcql_query
        .credentials
        .iter()
        .find(|candidate| &candidate.id == query_id)
        .ok_or_else(|| MdocFormatError::new(MdocFormatErrorReason::QueryMismatch))?;
    mdoc::select_mdl_disclosures(credential, query)
}
