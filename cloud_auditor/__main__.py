# cloud_auditor/__main__.py

"""Entry point for `python -m cloud_auditor`."""

import sys

from cloud_auditor.cli import build_parser, run


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    try:
        code = run(args)
    except KeyboardInterrupt:
        print("\nInterrupted.")
        code = 130
    except Exception as e:
        print(f"\nError: {e}", file=sys.stderr)
        if args.verbose:
            import traceback
            traceback.print_exc()
        code = 1

    sys.exit(code)


if __name__ == "__main__":
    main()
