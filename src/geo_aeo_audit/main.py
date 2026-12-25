"""Apify Store Actor entrypoint for GEO & AEO AI Search Readiness Auditor."""

from __future__ import annotations

import asyncio
from typing import Any

from .core import audit_urls


async def main() -> None:
    from apify import Actor

    async with Actor:
        actor_input: dict[str, Any] = await Actor.get_input() or {}
        try:
            rows, errors = await asyncio.to_thread(audit_urls, actor_input)
        except ValueError as exc:
            await Actor.fail(status_message=str(exc))
            return

        for row in rows:
            await Actor.push_data(row)

        if errors:
            await Actor.set_value("ERRORS", errors)
            for err in errors:
                Actor.log.warning(f"Skipped failed URL {err['url']} (not charged): {err['error']}")

        Actor.log.info(f"GEO & AEO Audit finished: pushed {len(rows)} audit(s), {len(errors)} skipped.")


if __name__ == "__main__":
    asyncio.run(main())
