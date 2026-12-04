# Fixture for `semgrep --test` -- never shipped in the image.
import os


# ruleid: aidw-platform-name
users = os.environ.get("AIDW_TEST_USERS")
# ok: aidw-platform-name
word = "aidwish"
