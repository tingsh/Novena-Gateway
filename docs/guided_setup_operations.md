# Guided Setup Gateway Operations

`guided_setup_v1` is the Gateway capability for secure Modbus equipment setup. The
Gateway advertises it only when its configuration enables a trusted clock, Linux
reports that the system clock is synchronized, and at least one Hub signing public
key is installed. A configuration flag is policy, not evidence that the live clock
is correct.

## Required security configuration

Configure these fields under `features.rpc`:

```json
{
  "trusted_clock": true,
  "trusted_command_keys": {
    "hub-signing-key-id": "<base64 Ed25519 public key>"
  },
  "revoked_command_key_ids": []
}
```

The remote configuration handler reuses those public keys unless
`features.remote_config.trusted_config_keys` is set explicitly. Keep the private key
in Novena Hub; it must never be installed on a Gateway.

The installer enables network time synchronization and the systemd wait-for-sync
service when they are available. At boot the Gateway may connect to MQTT while its
clock is still synchronizing, but it advertises `remote_control_clock_ready: false`
and withholds `guided_setup_v1`. Hub keeps scan, validation, configuration, and
deployment actions locked until a later heartbeat reports readiness. Do not widen
the signed-command timestamp window to work around an unsynchronized appliance.

The service account must be able to write:

- `features.remote_config.config_journal_path`
- `features.remote_config.last_known_good_path`
- the configured backup directory

The journal stores the highest activated revision and recent idempotency outcomes.
That makes a repeated MQTT delivery safe and prevents an older configuration from
replacing a newer one.

## Discovery safety

Discovery, device health, and telemetry polling are separate operations:

- discovery looks for unknown connected equipment;
- health checks assess equipment that is already configured; and
- telemetry polling reads configured equipment on its normal connector schedule.

Hub starts discovery with a signed `deployment_discover` diagnostic command carrying
a UUID `scan_id` and `scope: "attached_interfaces"`. The legacy `scan_devices` method
is a signed compatibility alias. The Gateway verifies the normal Ed25519 diagnostic
envelope, target serial, trusted clock, issuance/expiry, request identity, and key
trust before starting either name. Duplicate terminal `scan_id` values replay their
cached result, the active `scan_id` is idempotent, a different concurrent scan is
rejected, and cancellation must name the active scan.

An attached-interface scan enumerates native UART and USB serial adapters for bounded
Modbus RTU probing. It also scans TCP port 502 across no more than the directly
attached private `/24` window for each eligible physical IPv4 interface. Loopback,
container/virtual, public, link-local, and cellular WAN interfaces are excluded, and
a subnet smaller than `/24` is not expanded. A reachable Modbus TCP endpoint is probed
for Unit IDs 1–255 using read-only requests. Configured preferred IDs are tried first;
the full sweep still includes 255 when an older Gateway config lists only Unit 1.
This includes TCP-to-RTU bridges:
several responding Unit IDs at one IP address and port are reported as separate
candidates. The Gateway skips only already configured TCP Unit IDs, so a later scan
can find another device behind the same bridge. Probes are time bounded; a timeout
is reported as incomplete discovery rather than proof that no other device exists.
If an endpoint answers identically for many Unit IDs, the report marks its Unit ID
ambiguous instead of presenting hundreds of presumed devices. Hub must validate the
selected model and exact reading map before deployment. The Gateway reads standard
Modbus device-identification objects when supported; it does not use vendor-specific
register guesses to claim an exact model.

Direct Modbus RTU discovery scans Unit IDs 1–247 on available serial interfaces at
the configured baud rates (9600 and 19200 baud, 8N1 by default). A configured serial
interface is still skipped because a second serial client could interfere with live
polling. Other serial profiles or adding a device to an already active direct RTU bus
need a coordinated commissioning procedure. Generic USB and CAN interfaces are inventoried,
but protocol-specific automatic identification is not supported in this version.

Reports use `v1/gateway/{serial}/attributes` and include schema version, `scan_id`,
status, phase, counters, checked interfaces, unknown devices, skipped configured
interfaces, errors, and timestamps. The Gateway emits an initial `running` report,
incremental progress, and one terminal `complete`, `cancelled`, or `error` report.

Background scanning is off by default (`scan_on_boot: false` and
`scan_interval_seconds: 0`). Signed on-demand discovery remains available whenever
the discovery service is enabled. Sites that deliberately need a low-frequency
background inventory can opt in explicitly; onboarding must not depend on it.

## PLC signal validation

For a programmable PLC or generic I/O device, the Hub supplies a site-specific
mapping in a signed `deployment_validate` command. A connection-only check opens
the selected Modbus endpoint without reading registers. A datapoint check performs
only function-code 1, 2, 3, or 4 reads, with a maximum of 20 signals and four
objects per signal.

The Gateway decodes byte order, word order, data type, multiplier, and offset before
returning the typed value and sampled raw objects to the Hub. It also rejects
non-finite values and readings outside configured safety bounds. Conservative
defaults flag Celsius values outside -100 to 500 and percentage values outside
0 to 100 when the installer has not supplied bounds.

The returned mapping checksum identifies the exact signed request that was tested.
The Hub requires every signal to succeed and requires a user to confirm those
decoded readings before that mapping is eligible for connector configuration.
Changing the connection or mapping invalidates the evidence and requires another
test. This validation path never writes to field equipment.

## Activation and rollback

For a signed configuration, the Gateway verifies the target serial, expiry,
signature, checksum, revision, and idempotency key before activation. It then:

1. validates the complete candidate configuration;
2. saves the previous file as last-known-good;
3. atomically replaces the configuration;
4. starts each connector and reports per-connector evidence;
5. restores the last-known-good configuration if activation fails.

Legacy configuration payloads remain accepted during rollout. Do not enable or
manually claim `guided_setup_v1`; capability advertisement is derived from runtime
security readiness.
