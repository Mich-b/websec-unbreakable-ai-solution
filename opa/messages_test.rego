# Same cases as openfga/tests.fga.yaml.
package unbreakable.messages_test

import data.unbreakable.messages

msg := {"sender": "alice", "recipient": "bob"}

test_recipient_reads if messages.allow with input as {"action": "read", "user": "bob", "message": msg}

test_sender_cannot_read if not messages.allow with input as {"action": "read", "user": "alice", "message": msg}

test_other_cannot_read if not messages.allow with input as {"action": "read", "user": "carol", "message": msg}

test_sender_deletes if messages.allow with input as {"action": "delete", "user": "alice", "message": msg}

test_recipient_cannot_delete if not messages.allow with input as {"action": "delete", "user": "bob", "message": msg}

test_inbox_needs_all_data if {
	ids := messages.inbox with input as {"user": "bob"}
		with data.messages as {"m1": msg, "m2": {"sender": "bob", "recipient": "carol"}}
	ids == {"m1"}
}

# The context rule (not used by the app): same user, same message, only the hour differs.
test_office_hours_inside if messages.office_hours with input as {"hour": 9}

test_office_hours_outside if not messages.office_hours with input as {"hour": 22}
