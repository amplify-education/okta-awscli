"""Tests for AwsAuth.check_sts_token's handling of the STS validity probe."""

import os
from unittest import mock

from botocore.exceptions import ClientError, NoCredentialsError

from tests._helpers import HomeIsolatedTestCase, make_aws_auth


class TestCheckStsToken(HomeIsolatedTestCase):
    def setUp(self):
        super().setUp()
        os.environ.pop("AWS_SHARED_CREDENTIALS_FILE", None)
        aws_dir = os.path.join(self.tempdir, ".aws")
        os.makedirs(aws_dir)
        with open(os.path.join(aws_dir, "credentials"), "w") as f:
            f.write("[p1]\naws_access_key_id = x\naws_secret_access_key = y\n")
        session_cls = self.enterContext(mock.patch("oktaawscli.aws_auth.boto3.Session"))
        self.sts = session_cls.return_value.client.return_value

    def _client_error(self, code):
        return ClientError({"Error": {"Code": code, "Message": code}}, "GetCallerIdentity")

    def test_valid_credentials(self):
        self.assertTrue(make_aws_auth("p1").check_sts_token("p1"))

    def test_missing_credentials(self):
        self.sts.get_caller_identity.side_effect = NoCredentialsError()
        self.assertFalse(make_aws_auth("p1").check_sts_token("p1"))

    def test_any_sts_rejection_requests_new_credentials(self):
        for code in ("ExpiredToken", "InvalidClientTokenId", "SignatureDoesNotMatch", "AccessDenied"):
            with self.subTest(code=code):
                self.sts.get_caller_identity.side_effect = self._client_error(code)
                self.assertFalse(make_aws_auth("p1").check_sts_token("p1"))
