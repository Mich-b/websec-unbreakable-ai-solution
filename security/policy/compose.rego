# Policy-as-code for docker-compose.yml (DSOMM "Test the definition of virtualized environments").
# Trivy only checks the Dockerfiles; capabilities, ports, networks and read-only filesystems live in compose.
# Input: `docker compose config --format json` (the resolved file). CI fails when `deny` is not empty.
package compose

import rego.v1

# The only service that may publish ports, and then only on the loopback address.
edge := "bunkerweb"

# Containers that must start as root for a documented reason and keep a few capabilities (see the comments in compose).
root_allowed := {"certgen": {"CHOWN", "DAC_OVERRIDE", "FOWNER"}, "postgres": {"CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID"}}

deny contains msg if {
	some name, svc in input.services
	not "no-new-privileges:true" in object.get(svc, "security_opt", [])
	msg := sprintf("%s: security_opt must contain no-new-privileges:true", [name])
}

deny contains msg if {
	some name, svc in input.services
	not "ALL" in object.get(svc, "cap_drop", [])
	msg := sprintf("%s: cap_drop must contain ALL", [name])
}

deny contains msg if {
	some name, svc in input.services
	some cap in object.get(svc, "cap_add", [])
	not cap in object.get(root_allowed, name, set())
	msg := sprintf("%s: capability %s is not on the allow-list", [name, cap])
}

deny contains msg if {
	some name, svc in input.services
	object.get(svc, "privileged", false)
	msg := sprintf("%s: privileged containers are not allowed", [name])
}

deny contains msg if {
	some name, svc in input.services
	object.get(svc, "network_mode", "") == "host"
	msg := sprintf("%s: host networking is not allowed", [name])
}

deny contains msg if {
	some name, svc in input.services
	count(object.get(svc, "ports", [])) > 0
	name != edge
	msg := sprintf("%s: only %s may publish ports", [name, edge])
}

deny contains msg if {
	some p in input.services[edge].ports
	p.host_ip != "127.0.0.1"
	msg := sprintf("%s: port %v must be bound to 127.0.0.1", [edge, p.published])
}

deny contains msg if {
	some name, svc in input.services
	some v in object.get(svc, "volumes", [])
	v.source == "/var/run/docker.sock"
	msg := sprintf("%s: the Docker socket must never be mounted", [name])
}

# Third-party images by digest; our own images are built locally from pinned base images.
deny contains msg if {
	some name, svc in input.services
	not startswith(svc.image, "unbreakable/")
	not contains(svc.image, "@sha256:")
	msg := sprintf("%s: image %s is not pinned by digest", [name, svc.image])
}
