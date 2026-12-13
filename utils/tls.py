"""
TLS helpers for Resistine's own servers.

The Resistine servers (e.g. dashboard.resisti.net) serve a leaf-only
certificate signed by the internal Resistine root CA, which the default
certifi store cannot validate. This resolves the CA bundle to verify them
with, without ever disabling verification.

Author: Resistine Team
Copyright (c) Resistine 2025
Licensed under the GNU General Public License v2 or later
"""

import os

from utils import settings

CA_FILE_NAME = "resistine-rootCA.pem"


def resistine_ca_verify():
    """Return the ``verify`` value (path or True) for requests/httpx.

    Resolution order: RESISTINE_CA_BUNDLE env var, a
    ``certs/resistine-rootCA.pem`` override in the config dir, then the root
    CA bundled with the app. If all are missing (shouldn't happen -- the
    bundled cert ships in resources/), fall back to standard verification
    rather than disabling it.
    """
    ca = os.environ.get("RESISTINE_CA_BUNDLE")
    if ca and os.path.isfile(ca):
        return ca
    ca = os.path.join(settings.get_config_dir(), "certs", CA_FILE_NAME)
    if os.path.isfile(ca):
        return ca
    from utils.functions import get_resource_path
    ca = get_resource_path(os.path.join("resources", "certs", CA_FILE_NAME))
    if os.path.isfile(ca):
        return ca
    return True
