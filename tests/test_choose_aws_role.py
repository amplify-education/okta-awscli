"""Tests for AwsAuth.choose_aws_role when the saved role is or isn't assigned."""

import io
from unittest import mock

from oktaawscli.aws_auth import AwsAuth
from tests._helpers import HomeIsolatedTestCase, make_aws_auth

SAVED = ("arn:aws:iam::111111111111:role/saved", "arn:aws:iam::111111111111:saml-provider/okta", "dev")
OTHER = ("arn:aws:iam::222222222222:role/other", "arn:aws:iam::222222222222:saml-provider/okta", "prod")


class TestChooseAwsRole(HomeIsolatedTestCase):
    def setUp(self):
        super().setUp()
        self.role_info = self.enterContext(mock.patch.object(AwsAuth, "_AwsAuth__get_role_info"))
        self.enterContext(mock.patch.object(AwsAuth, "_AwsAuth__extract_available_roles_from", return_value=[]))
        self.input = self.enterContext(mock.patch("builtins.input"))
        self.stderr = self.enterContext(mock.patch("sys.stderr", new_callable=io.StringIO))
        self.enterContext(mock.patch("sys.stdout", new_callable=io.StringIO))
        self.auth = make_aws_auth("dev")

    def test_saved_role_assigned_is_used_without_prompt(self):
        self.auth.role = SAVED[0]
        self.role_info.return_value = [OTHER, SAVED]
        self.assertEqual(self.auth.choose_aws_role("assertion"), SAVED)
        self.input.assert_not_called()

    def test_saved_role_missing_prompts_even_for_single_other_role(self):
        self.auth.role = SAVED[0]
        self.role_info.return_value = [OTHER]
        self.input.return_value = "1"
        self.assertEqual(self.auth.choose_aws_role("assertion"), OTHER)
        self.input.assert_called_once()
        self.assertIn("is not assigned to you", self.stderr.getvalue())

    def test_single_role_without_saved_role_is_used_without_prompt(self):
        self.role_info.return_value = [OTHER]
        self.assertEqual(self.auth.choose_aws_role("assertion"), OTHER)
        self.input.assert_not_called()

    def test_no_roles_exits_with_error(self):
        self.role_info.return_value = []
        with self.assertRaises(SystemExit) as ctx:
            self.auth.choose_aws_role("assertion")
        self.assertEqual(ctx.exception.code, 1)
        self.assertIn("No AWS roles", self.stderr.getvalue())
        self.input.assert_not_called()
