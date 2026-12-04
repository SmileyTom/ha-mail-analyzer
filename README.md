# Home Assistant app for mail-analyzer

[![Add repository to Home Assistant](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2FSmileyTom%2Fha-mail-analyzer)

An app (add-on) repository for Home Assistant OS / Supervised with one app:

**mail-analyzer sign-in** – puts *Mail-Analyzer* into the sidebar. A click signs you in to
[mail-analyzer](https://github.com/SmileyTom/mail-analyzer) with your Home Assistant user, by
default as one factor next to your own passkey or one-time code. mail-analyzer keeps running where
it is; the app only hands the sign-in over (one-time Ed25519 token, at most 60 seconds).

Needs a mail-analyzer version with sign-in through Home Assistant (the next release after 1.5.0).

## Install

1. Home Assistant → *Settings → Apps → App store* → ⋮ → *Repositories* → add
   `https://github.com/SmileyTom/ha-mail-analyzer` (or use the button above).
2. Install **mail-analyzer sign-in**, start it and follow the steps on its *Documentation* tab
   ([DOCS.md](mail_analyzer_login/DOCS.md)).

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest
```

With mail-analyzer installed in the same environment (`pip install -e ../mail-analyzer`) the tests
also check the tokens with mail-analyzer's own verifier.

## License

MIT, see [LICENSE](LICENSE).
