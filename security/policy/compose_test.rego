package compose_test

import rego.v1

import data.compose

ok := {"services": {
	"bunkerweb": {"image": "x@sha256:1", "security_opt": ["no-new-privileges:true"], "cap_drop": ["ALL"],
		"ports": [{"host_ip": "127.0.0.1", "published": "443"}]},
	"api": {"image": "unbreakable/api:local", "security_opt": ["no-new-privileges:true"], "cap_drop": ["ALL"]},
}}

test_good_file_passes if count(compose.deny) == 0 with input as ok

test_published_port_on_api_is_denied if {
	bad := json.patch(ok, [{"op": "add", "path": "/services/api/ports", "value": [{"host_ip": "127.0.0.1", "published": "8080"}]}])
	count(compose.deny) == 1 with input as bad
}

test_port_on_all_interfaces_is_denied if {
	bad := json.patch(ok, [{"op": "replace", "path": "/services/bunkerweb/ports/0/host_ip", "value": "0.0.0.0"}])
	count(compose.deny) == 1 with input as bad
}

test_missing_cap_drop_is_denied if {
	bad := json.remove(ok, ["services/api/cap_drop"])
	count(compose.deny) == 1 with input as bad
}

test_extra_capability_is_denied if {
	bad := json.patch(ok, [{"op": "add", "path": "/services/api/cap_add", "value": ["NET_ADMIN"]}])
	count(compose.deny) == 1 with input as bad
}

test_unpinned_image_is_denied if {
	bad := json.patch(ok, [{"op": "replace", "path": "/services/bunkerweb/image", "value": "nginx:latest"}])
	count(compose.deny) == 1 with input as bad
}

test_docker_socket_is_denied if {
	bad := json.patch(ok, [{"op": "add", "path": "/services/api/volumes", "value": [{"source": "/var/run/docker.sock"}]}])
	count(compose.deny) == 1 with input as bad
}
