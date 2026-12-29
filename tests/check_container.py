"""Validate the normalized production Compose configuration."""

import json
import sys
from pathlib import Path


def main(path):
    config = json.loads(Path(path).read_text())
    assert set(config["services"]) == {"sync"}
    service = config["services"]["sync"]
    assert service["user"] == "10001:10001"
    assert service["read_only"] is True
    assert service["init"] is True
    assert service["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in service["security_opt"]
    assert service["pids_limit"] <= 64
    assert service["mem_limit"] and service["cpus"]
    assert service["ulimits"]["core"] in (0, {}, {"soft": 0, "hard": 0})
    assert "status --healthcheck" in service["healthcheck"]["test"][1]
    assert {mount["target"] for mount in service["volumes"]} == {
        "/downloads",
        "/config",
    }
    assert all(
        mount["type"] == "bind" and not mount["bind"]["create_host_path"]
        for mount in service["volumes"]
    )
    assert not service.get("ports")
    assert not service.get("privileged")
    assert not any(key.startswith("AUTH_JSON") for key in service["environment"])


if __name__ == "__main__":
    main(sys.argv[1])
