# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Load the verifier control types from the canonical generated descriptor."""

from control_proto_json import load_pool, message_class

_POOL = load_pool("openid4vp_application.pb.hex")
_PACKAGE = "reallyme.openid4vp.v1."


def verifier_message(name):
    return message_class(_POOL, _PACKAGE + name)


VerifierLaunchRequest = verifier_message("VerifierLaunchRequest")
VerifierLaunchResponse = verifier_message("VerifierLaunchResponse")
VerifierEvidenceContext = verifier_message("VerifierEvidenceContext")
VerifierEvidenceExport = verifier_message("VerifierEvidenceExport")
VerifierEvidenceIndex = verifier_message("VerifierEvidenceIndex")
VerifierEvidenceHttpError = verifier_message("VerifierEvidenceHttpError")
