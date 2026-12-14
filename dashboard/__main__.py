import asyncio
import sys

from dashboard.server import main, parse_args

if __name__ == "__main__":
    try:
        asyncio.run(main(parse_args()))
    except KeyboardInterrupt:
        sys.exit(0)
