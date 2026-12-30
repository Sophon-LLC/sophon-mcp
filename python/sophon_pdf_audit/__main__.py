"""Allow running `python3 -m sophon_pdf_audit` directly."""

from .cli import main

raise SystemExit(main())
