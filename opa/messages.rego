# The same authorization rules as openfga/model.fga, written for OPA (Rego), for the comparison in
# docs/bijlage-autorisatie.md. NOT used by the app: OpenFGA is the PDP. Tested in CI with `opa test opa/`.
#
# The difference shows in what the PEP must send: OPA is stateless, so every question needs the facts
# (who is sender/recipient of this message) in `input`, or all messages must be loaded into OPA as `data`.
package unbreakable.messages

default allow := false

# read: only the recipient (OpenFGA: define can_read: recipient)
allow if {
	input.action == "read"
	input.message.recipient == input.user
}

# delete: only the sender (OpenFGA: define can_delete: sender)
allow if {
	input.action == "delete"
	input.message.sender == input.user
}

# "Which messages may I read?" (OpenFGA: one ListObjects call). OPA can only answer this when ALL messages are in
# data.messages, i.e. a copy of the database inside the PDP - or with partial evaluation, which turns the policy
# into a WHERE clause that the API then has to run itself.
inbox contains id if {
	some id, m in data.messages
	m.recipient == input.user
}

# A context rule is where OPA is stronger: e.g. deny reading outside office hours, with the hour in the input.
# (OpenFGA: a condition on the tuple, with the hour sent as context.)
office_hours if {
	input.hour >= 8
	input.hour < 18
}
