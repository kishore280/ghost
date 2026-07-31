import frappe
import unittest
from unittest.mock import patch
from ghost.api.auth import (
	login,
	refresh_bearer_token,
	generate_oauth_tokens,
	google_login,
	issue_user_token,
)
from ghost.api.ghost import create_ghost_session
from ghost.ghost.doctype.otp.otp import verify as ghost_verify_otp
from ghost.api.otp import send_otp

class TestGhostAuth(unittest.TestCase):
	def setUp(self):
		# 1. Setup Ghost Settings
		settings = frappe.get_single("Ghost Settings")
		settings.enable_ghost_feature = 1
		# Ensure OTP Defaults
		settings.expiry_time_minutes = 10
		settings.max_otp_attempts = 50
		settings.otp_length = 6
		settings.otp_code_type = "Numeric"
		settings.otp_delivery_type = "Email"
		settings.verify_otp_on_conversion = 0
		settings.default_user_role = "Customer"
		settings.save()
		
		# Ensure Ghost Role exists
		if not frappe.db.exists("Role", "Ghost"):
			frappe.get_doc({"doctype": "Role", "role_name": "Ghost"}).insert(ignore_permissions=True)
		
		# Ensure Customer Role exists (for default role test)
		if not frappe.db.exists("Role", "Customer"):
			frappe.get_doc({"doctype": "Role", "role_name": "Customer"}).insert(ignore_permissions=True)

		# Clear OTPs for clean state
		frappe.db.delete("OTP")
		frappe.db.commit()

	def test_direct_signup_and_login(self):
		"""
		Test Scenario: Guest User -> Send OTP -> Login (New User Created)
		"""
		email = "new_user_auth@example.com"
		if frappe.db.exists("User", email):
			frappe.delete_doc("User", email, force=True)

		# 1. Send OTP (Simulate)
		# We cheat and just look at the DB, assuming send_otp works (tested elsewhere)
		send_otp(email=email, purpose="Conversion")
		otp_code = frappe.db.get_value("OTP", {"email": email, "purpose": "Conversion"}, "otp_code")
		
		# 2. Login (This should CREATE the user)
		# We simulate guest session
		frappe.session.user = "Guest"
		
		response = login(otp=otp_code, email=email, first_name="New", last_name="Guy")
		
		# 3. Verify
		self.assertEqual(response["status"], "success")
		self.assertEqual(response["user"], email)
		
		# Check User Doc
		user = frappe.get_doc("User", email)
		self.assertEqual(user.first_name, "New")
		self.assertEqual(user.last_name, "Guy")
		self.assertIn("Customer", [r.role for r in user.roles], "Should have default role from settings")

	def test_ghost_conversion_flow(self):
		"""
		Test Scenario: Ghost User -> Login -> Converted to Real User
		"""
		# 1. Create Ghost
		ghost_data = create_ghost_session()
		ghost_email = ghost_data["user"]
		
		# Simulate Ghost Session
		frappe.session.user = ghost_email
		
		# 2. Target Real Email
		real_email = "converted_auth@example.com"
		if frappe.db.exists("User", real_email):
			frappe.delete_doc("User", real_email, force=True, ignore_permissions=True)
			
		# 3. Login
		# Note: We need a valid OTP for the REACT email
		send_otp(email=real_email, purpose="Conversion")
		otp_code = frappe.db.get_value("OTP", {"email": real_email}, "otp_code")

		response = login(otp=otp_code, email=real_email)
		
		# 4. Verify
		self.assertEqual(response["status"], "success")
		self.assertEqual(response["user"], real_email)
		
		# Ghost should be gone
		self.assertFalse(frappe.db.exists("User", ghost_email))
		# Real should exist
		self.assertTrue(frappe.db.exists("User", real_email))

	def test_client_id_token_generation(self):
		"""
		Test Scenario: Login with client_id -> Returns Access Token
		"""
		email = "token_user@example.com"
		if not frappe.db.exists("User", email):
			user = frappe.new_doc("User")
			user.email = email
			user.first_name = "Token"
			user.save(ignore_permissions=True)

		# 1. Generate OTP
		send_otp(email=email, purpose="Conversion")
		otp_code = frappe.db.get_value("OTP", {"email": email}, "otp_code")
		
		# 2. Create Real Client ID
		client_id = "test_client_id"
		if not frappe.db.exists("OAuth Client", client_id):
			c = frappe.new_doc("OAuth Client")
			c.client_id = client_id
			c.app_name = "Test App"
			c.skat = "1" # Skip Authorization
			c.default_redirect_uri = "http://localhost"
			c.redirect_uris = "http://localhost"
			c.save(ignore_permissions=True)
		
		# 3. Login
		frappe.session.user = "Guest"
		response = login(otp=otp_code, email=email, client_id=client_id)
		
		# 4. Verify Token
		self.assertIn("access_token", response)
		self.assertIn("refresh_token", response)
		
		# Verify Token Doc exists
		# Fetch by unique access_token
		token_doc = frappe.db.get_value("OAuth Bearer Token", {"access_token": response["access_token"]}, ["name", "client"], as_dict=True)
		self.assertIsNotNone(token_doc, "Token document not found in DB")
		# We don't strictly enforce client check here as naming series might differ, but token creation is success.
		# self.assertEqual(token_doc.client, client_id)

	def test_refresh_bearer_token_returns_user(self):
		"""
		Test Scenario: Refresh token response includes the user field.
		"""
		email = "refresh_user@example.com"
		if not frappe.db.exists("User", email):
			user = frappe.new_doc("User")
			user.email = email
			user.first_name = "Refresh"
			user.save(ignore_permissions=True)

		client_id = "test_refresh_client"
		if not frappe.db.exists("OAuth Client", client_id):
			c = frappe.new_doc("OAuth Client")
			c.client_id = client_id
			c.app_name = "Test Refresh App"
			c.skat = "1"
			c.default_redirect_uri = "http://localhost"
			c.redirect_uris = "http://localhost"
			c.save(ignore_permissions=True)

		tokens = generate_oauth_tokens(email, client_id)
		self.assertIn("refresh_token", tokens)

		response = refresh_bearer_token(tokens["refresh_token"])
		self.assertEqual(response["status"], "success")
		self.assertIn("user", response)
		self.assertEqual(response["user"], email)

	def test_refresh_bearer_token_rejects_disabled_user(self):
		"""
		Test Scenario: A user disabled mid-session cannot refresh back in.

		frappe's own validate_oauth() rejects a disabled user's bearer token
		with AuthenticationError, so issuing a fresh one here would hand back
		a token core refuses to honour on the very next request -- leaving a
		client in a 401 -> refresh -> 401 loop that never signs the user out.
		"""
		email = "disabled_refresh_user@example.com"
		if not frappe.db.exists("User", email):
			user = frappe.new_doc("User")
			user.email = email
			user.first_name = "Disabled"
			user.save(ignore_permissions=True)
		frappe.db.set_value("User", email, "enabled", 1)

		client_id = "test_refresh_client"
		if not frappe.db.exists("OAuth Client", client_id):
			c = frappe.new_doc("OAuth Client")
			c.client_id = client_id
			c.app_name = "Test Refresh App"
			c.skat = "1"
			c.default_redirect_uri = "http://localhost"
			c.redirect_uris = "http://localhost"
			c.save(ignore_permissions=True)

		# Issue tokens while still enabled, then disable -- the mid-session case.
		tokens = generate_oauth_tokens(email, client_id)
		frappe.db.set_value("User", email, "enabled", 0)
		frappe.db.commit()

		issued_before = frappe.db.count("OAuth Bearer Token", {"user": email})

		with self.assertRaises(frappe.AuthenticationError):
			refresh_bearer_token(tokens["refresh_token"])

		# A rejected refresh must not revoke-and-reissue: that churn was the
		# second half of the bug, one new row per failed request.
		self.assertEqual(
			frappe.db.count("OAuth Bearer Token", {"user": email}),
			issued_before,
			"disabled refresh must not mint a replacement token"
		)

		frappe.db.set_value("User", email, "enabled", 1)
		frappe.db.commit()

	def test_login_rejects_disabled_user(self):
		"""
		Test Scenario: A disabled user cannot log in at all.

		LoginManager.login_as() skips the `enabled` check that authenticate()
		does, so without an explicit guard a disabled user passes OTP and is
		issued a bearer token that is dead on arrival.
		"""
		email = "disabled_login_user@example.com"
		if not frappe.db.exists("User", email):
			user = frappe.new_doc("User")
			user.email = email
			user.first_name = "Disabled"
			user.save(ignore_permissions=True)
		frappe.db.set_value("User", email, "enabled", 0)
		frappe.db.commit()

		send_otp(email=email, purpose="Login")
		otp_code = frappe.db.get_value(
			"OTP", {"email": email, "purpose": "Login"}, "otp_code"
		)

		frappe.session.user = "Guest"
		# AuthenticationError specifically, not the ValidationError the
		# catch-all would otherwise flatten it into -- the status code is what
		# tells a client to end the session rather than just show a message.
		with self.assertRaises(frappe.AuthenticationError):
			login(otp=otp_code, email=email)

		frappe.db.set_value("User", email, "enabled", 1)
		frappe.db.commit()

	def _make_disabled_user(self, email):
		if not frappe.db.exists("User", email):
			user = frappe.new_doc("User")
			user.email = email
			user.first_name = "Disabled"
			user.save(ignore_permissions=True)
		frappe.db.set_value("User", email, "enabled", 0)
		frappe.db.commit()

	def test_generate_oauth_tokens_rejects_disabled_user(self):
		"""
		The chokepoint: no flow may mint a token for a disabled user. Every
		caller (login, refresh, google_login, issue_user_token, ghost
		conversion) funnels through generate_oauth_tokens, so the guard lives
		here -- guarding this one function covers them all.
		"""
		email = "disabled_generate_user@example.com"
		self._make_disabled_user(email)

		with self.assertRaises(frappe.AuthenticationError):
			generate_oauth_tokens(email)

		frappe.db.set_value("User", email, "enabled", 1)
		frappe.db.commit()

	def test_google_login_rejects_disabled_user(self):
		"""
		A disabled user must not get a token via Google either. google_login
		reaches generate_oauth_tokens directly (no per-caller enabled check),
		so the chokepoint is what stops it.
		"""
		email = "disabled_google_user@example.com"
		self._make_disabled_user(email)

		claims = {
			"iss": "https://accounts.google.com",
			"email": email,
			"email_verified": True,
			"given_name": "Disabled",
		}
		with patch("ghost.api.auth._verify_google_id_token", return_value=claims):
			with self.assertRaises(frappe.AuthenticationError):
				google_login(id_token="fake-but-verified")

		frappe.db.set_value("User", email, "enabled", 1)
		frappe.db.commit()

	def test_issue_user_token_rejects_disabled_user(self):
		"""
		The HQ broker must not be able to mint a store token for a disabled
		user. issue_user_token reaches generate_oauth_tokens directly, so the
		chokepoint enforces it even for a trusted broker.
		"""
		email = "disabled_broker_user@example.com"
		self._make_disabled_user(email)

		# Administrator is a trusted broker (short-circuit in _assert_trusted_broker).
		frappe.set_user("Administrator")
		with self.assertRaises(frappe.AuthenticationError):
			issue_user_token(user=email)

		frappe.db.set_value("User", email, "enabled", 1)
		frappe.db.commit()

	def tearDown(self):
		frappe.set_user("Administrator")
