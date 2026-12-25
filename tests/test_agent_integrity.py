from pathlib import Path

import agent


def test_hash_chain_integrity_and_tamper_detection(tmp_path: Path) -> None:
    db_file = tmp_path / "test_ghost.db"
    log_dir = tmp_path / "logs"

    first = agent.run_audit(db_path=db_file, log_dir=log_dir)
    second = agent.run_audit(db_path=db_file, log_dir=log_dir)

    assert first["prev_hash"] == agent.GENESIS_HASH
    assert second["prev_hash"] == first["event_hash"]

    with agent.get_db_connection(db_file) as conn:
        valid, count, err = agent.verify_hash_chain(conn)
        assert valid is True
        assert count == 2
        assert err is None

        conn.execute(
            "UPDATE audit_events SET payload_json = '{\"tampered\":true}' WHERE id = 1;"
        )
        valid_after, bad_id, err_after = agent.verify_hash_chain(conn)
        assert valid_after is False
        assert bad_id == 1
        assert err_after is not None
        assert "tampering detected" in err_after


def test_ipv4_hex_decoder() -> None:
    decoded = agent._decode_ipv4_hex("0100007F:1F90")
    assert decoded == "127.0.0.1:8080"


def test_android15_interface_parsers_and_fallback(monkeypatch) -> None:
    ip_sample = (
        "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT\n"
        "2: wlan0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP mode DORMANT\n"
        "3: dummy0: <BROADCAST,NOARP> mtu 1500 state DOWN mode DEFAULT\n"
    )
    parsed_ip = agent._parse_ip_link_output(ip_sample)
    names_ip = [item["interface"] for item in parsed_ip]
    assert "lo" in names_ip
    assert "wlan0" in names_ip
    assert "dummy0" not in names_ip
    assert all(item["source"] == "ip" for item in parsed_ip)

    ifconfig_sample = (
        "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
        "        inet 127.0.0.1  netmask 255.0.0.0\n"
        "wlan0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
        "        inet 192.168.1.99  netmask 255.255.255.0\n"
    )
    parsed_ifc = agent._parse_ifconfig_output(ifconfig_sample)
    assert [item["interface"] for item in parsed_ifc] == ["lo", "wlan0"]
    assert "192.168.1.99" not in str(parsed_ifc)

    # Simulate Android 15 SELinux PermissionError on /proc/net/dev
    def deny_read_text(self, *args, **kwargs):
        raise PermissionError("SELinux denied /proc/net/dev")

    monkeypatch.setattr(Path, "read_text", deny_read_text)
    monkeypatch.setattr(agent, "_collect_interfaces_fallback", lambda: parsed_ip)
    assert agent.collect_interfaces() == parsed_ip


def test_storage_telemetry_low_disk_warning(tmp_path: Path) -> None:
    high_thresh = agent.collect_storage_telemetry(target_path=tmp_path, min_free_gb=999_999.0)
    assert high_thresh["low_storage_warning"] is True
    assert high_thresh["free_gb"] is not None

    zero_thresh = agent.collect_storage_telemetry(target_path=tmp_path, min_free_gb=0.0)
    assert zero_thresh["low_storage_warning"] is False


def test_detect_baseline_drift_and_cli(tmp_path: Path, capsys) -> None:
    db_file = tmp_path / "drift.db"
    with agent.get_db_connection(db_file) as conn:
        agent.init_db(conn)
        empty = agent.detect_baseline_drift(conn)
        assert empty["has_baseline"] is False

        agent.record_event(
            conn,
            "security_audit",
            {
                "binaries": {"python3": "/usr/bin/python3", "nmap": "/usr/bin/nmap"},
                "interfaces": [{"interface": "lo"}],
                "listening_sockets": [{"proto": "tcp", "local": "127.0.0.1:8787"}],
            },
        )
        agent.record_event(
            conn,
            "security_audit",
            {
                "binaries": {"python3": "/usr/bin/python3", "wg": "/usr/bin/wg"},
                "interfaces": [{"interface": "lo"}, {"interface": "wlan0"}],
                "listening_sockets": [
                    {"proto": "tcp", "local": "127.0.0.1:8787"},
                    {"proto": "tcp", "local": "0.0.0.0:9090"},
                ],
            },
        )
        drift = agent.detect_baseline_drift(conn)
        assert drift["has_baseline"] is True
        assert drift["drift_detected"] is True
        assert drift["binaries_added"] == ["wg"]
        assert drift["binaries_removed"] == ["nmap"]
        assert drift["interfaces_added"] == ["wlan0"]
        assert drift["sockets_added"] == ["tcp:0.0.0.0:9090"]

    rc = agent.main(["--diff-baseline", "--db", str(db_file)])
    assert rc == 0
    import json

    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["drift_detected"] is True

