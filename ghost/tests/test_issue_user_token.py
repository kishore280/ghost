import unittest

import frappe

from ghost.api.auth import issue_user_token


class TestIssueUserToken(unittest.TestCase):
	def setUp(self):
		settings = frappe.get_single("Ghost Settings")
		settings.default_user_role = "Customer"
		settings.save()

		if not frappe.db.exists("Role", "Customer"):
			frappe.get_doc({"doctype": "Role", "role_name": "Customer"}).insert(
				ignore_permissions=True
			)

		self.client_id = "test_issue_client"
		if not frappe.db.exists("OAuth Client", self.client_id):
			client = frappe.new_doc("OAuth Client")
			client.client_id = self.client_id
			client.app_name = "Test Issue App"
			client.skat = "1"
			client.default_redirect_uri = "http://localhost"
			client.redirect_uris = "http://localhost"
			client.save(ignore_permissions=True)

		frappe.set_user("Administrator")

	def _delete_user(self, email):
		if frappe.db.exists("User", email):
			frappe.delete_doc("User", email, force=True, ignore_permissions=True)

	def _make_user(self, email):
		if not frappe.db.exists("User", email):
			user = frappe.new_doc("User")
			user.email = email
			user.first_name = "T"
			user.save(ignore_permissions=True)
		return email

	def test_mints_for_existing_user(self):
		email = self._make_user("issue_existing@example.com")
		resp = issue_user_token(user=email, client_id=self.client_id)
		self.assertEqual(resp["status"], "success")
		self.assertEqual(resp["user"], email)
		self.assertIn("access_token", resp)

	def test_jit_creates_new_user_with_phone(self):
		email = "issue_new@example.com"
		self._delete_user(email)
		resp = issue_user_token(
			user=email, client_id=self.client_id, mobile_no="9990001111"
		)
		self.assertEqual(resp["user"], email)
		self.assertIn("access_token", resp)
		self.assertTrue(frappe.db.exists("User", email))
		self.assertEqual(frappe.db.get_value("User", email, "mobile_no"), "9990001111")

	def test_rejects_new_user_without_phone(self):
		# Safety net — phoneless account must not be provisioned on a store.
		email = "issue_nophone@example.com"
		self._delete_user(email)
		with self.assertRaises(frappe.ValidationError):
			issue_user_token(user=email, client_id=self.client_id)  # no mobile_no
		self.assertFalse(frappe.db.exists("User", email))

	def test_untrusted_caller_is_blocked(self):
		# An ordinary logged-in user (no "HQ Broker" role) must not mint tokens.
		caller = self._make_user("plain_caller@example.com")
		frappe.set_user(caller)
		try:
			with self.assertRaises(frappe.PermissionError):
				issue_user_token(user="victim@example.com", client_id=self.client_id)
		finally:
			frappe.set_user("Administrator")

	def tearDown(self):
		frappe.set_user("Administrator")
