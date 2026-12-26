#!/usr/bin/env python3
"""Extract the allowlisted document pack from a verified RR-001 sample bundle.

Run the rr001-verify CLI on the bundle before invoking this helper. This script
checks record structure/CRC and document digests, but does not replace the Rust
verifier's Merkle and parity commitment checks.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.build_sample_archive import DOCUMENTS, extract_document_pack, unpack_documents


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path, help="bundle already verified with rr001-verify")
    parser.add_argument("output_directory", type=Path, help="new directory for extracted documents")
    args = parser.parse_args()

    header, packed = extract_document_pack(args.bundle.read_bytes())
    files = unpack_documents(packed)
    output = args.output_directory.resolve()
    output.mkdir(parents=True, exist_ok=False)
    for relative in DOCUMENTS:
        destination = output / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(files[relative])

    print(json.dumps({
        "archive_id_hex": header["archive_id"].hex(),
        "documents_extracted": [
            {
                "path": relative,
                "bytes": len(files[relative]),
                "sha256": hashlib.sha256(files[relative]).hexdigest(),
            }
            for relative in DOCUMENTS
        ],
        "output_directory": str(output),
        "verification_note": "Run rr001-verify before extraction; this helper checks record CRCs and document digests only.",
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
