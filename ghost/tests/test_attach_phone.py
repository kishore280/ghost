import unittest

import frappe

from ghost.api.ghost import attach_phone


class TestAttachPhone(unittest.TestCase):
	def setUp(self):
		settings = frappe.get_single("Ghost Settings")
		settings.sandbox_mode = 0
		settings.otp_delivery_type = "SMS"
		settings.save()
		frappe.db.delete("OTP")
		frappe.set_user("Administrator")

	def _make_otp(self, phone, code="123456", purpose="Add Phone"):
		frappe.get_doc(
			{
				"doctype": "OTP",
				"otp_code": code,
				"phone": phone,
				"purpose": purpose,
				"status": "Valid",
				"delivery_method": "SMS",
			}
		).insert(ignore_permissions=True)
		return code

	def _make_user(self, email, mobile_no=None):
		if frappe.db.exists("User", email):
			frappe.delete_doc("User", email, force=True, ignore_permissions=True)
		user = frappe.new_doc("User")
		user.email = email
		user.first_name = "Test"
		if mobile_no:
			user.mobile_no = mobile_no
		user.save(ignore_permissions=True)
		return email

	def test_attach_phone_to_current_user(self):
		email = self._make_user("google_attach@example.com")
		frappe.set_user(email)
		code = self._make_otp("9990000001")

		resp = attach_phone(phone="9990000001", otp_code=code)

		self.assertEqual(resp["status"], "success")
		frappe.set_user("Administrator")
		self.assertEqual(frappe.db.get_value("User", email, "mobile_no"), "9990000001")

	def test_reject_number_owned_by_real_user(self):
		self._make_user("owner_real@example.com", mobile_no="9990000002")
		me = self._make_user("google_reject@example.com")
		frappe.set_user(me)
		code = self._make_otp("9990000002")

		with self.assertRaises(frappe.ValidationError):
			attach_phone(phone="9990000002", otp_code=code)

		frappe.set_user("Administrator")
		# Current user must NOT have taken the number.
		self.assertNotEqual(frappe.db.get_value("User", me, "mobile_no"), "9990000002")

	def test_reclaim_number_from_placeholder(self):
		placeholder = self._make_user("9990000003@mobile.login", mobile_no="9990000003")
		me = self._make_user("google_reclaim@example.com")
		frappe.set_user(me)
		code = self._make_otp("9990000003")

		resp = attach_phone(phone="9990000003", otp_code=code)

		self.assertEqual(resp["status"], "success")
		frappe.set_user("Administrator")
		self.assertEqual(frappe.db.get_value("User", me, "mobile_no"), "9990000003")
		# Placeholder released its number.
		self.assertIsNone(frappe.db.get_value("User", placeholder, "mobile_no"))

	def test_invalid_otp_rejected(self):
		me = self._make_user("google_badotp@example.com")
		frappe.set_user(me)
		self._make_otp("9990000004", code="123456")

		with self.assertRaises(frappe.ValidationError):
			attach_phone(phone="9990000004", otp_code="000000")

		frappe.set_user("Administrator")
		self.assertNotEqual(frappe.db.get_value("User", me, "mobile_no"), "9990000004")

	def tearDown(self):
		frappe.set_user("Administrator")
