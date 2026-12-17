import logging
import re

import requests

from anchore_security_cli.identifiers.aliases import Aliases
from anchore_security_cli.identifiers.providers.provider import Provider, ProviderRecord


class Spring(Provider):
    """Spring publishes advisories days or weeks before the corresponding CVE records are published."""

    def __init__(self):
        # The data behind https://spring.io/security.  Don't use the atom feed, it stops at 50 entries and Spring has
        # published 90 advisories in one day
        self.url = "https://spring.io/page-data/security/page-data.json"
        super().__init__(
            name="Spring Security Advisories",
        )

    def _fetch(self) -> list[ProviderRecord]:
        try:
            response = requests.get(self.url, timeout=30)
            response.raise_for_status()
            return self._parse(response.json()["result"]["data"]["cves"]["nodes"])
        except (requests.RequestException, AttributeError, KeyError, TypeError, ValueError) as e:
            # These ids only exist to get ahead of CVE5, which allocates them later anyway, so don't block every
            # other allocation because spring.io is unavailable or its undocumented format changed
            logging.error(f"Unable to fetch {self.name}, skipping: {e!r}")
            return []

    def _parse(self, nodes: list[dict]) -> list[ProviderRecord]:
        records = []
        for node in nodes:
            cve_id = node["fields"]["slug"].upper()
            if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
                logging.warning(f"Skipping unexpected {self.name} entry: {cve_id!r}")
                continue

            records.append(
                ProviderRecord(
                    id=cve_id,
                    aliases=Aliases.from_list([cve_id], provider=self.name),
                    published=self._parse_date(node["fields"]["publishedAt"]),
                ),
            )

        return records
