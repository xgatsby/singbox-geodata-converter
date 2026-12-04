# singbox-geodata-converter

Convert Xray GeoSite/GeoIP protobuf `.dat` files into sing-box 1.14.6 Rule Set source JSON and compiled `.srs` files.

The converter is designed for IPv4-only GeoIP output and creates separate JP, MM, and PH rule sets. Conversion is deterministic, checksum-verified, and audited in CI.

> The first workflow implementation and its compatibility checks are being added on a feature branch. No generated data is published until source checksums and sing-box compilation pass.
