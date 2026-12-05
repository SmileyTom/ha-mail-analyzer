# mail-analyzer sign-in

Puts **Mail-Analyzer** into the Home Assistant sidebar. A click opens mail-analyzer and signs you
in with your Home Assistant user – by default as one factor, so mail-analyzer still asks for your
own second factor (passkey or one-time code).

mail-analyzer runs elsewhere (for example in Docker on another computer). This app does not show
it inside Home Assistant; it hands the sign-in over and your browser moves to mail-analyzer.

## How it works

1. You click **Mail-Analyzer** in the sidebar. Home Assistant checks your session and tells the
   app who you are (only through Ingress; the app publishes no port).
2. The app signs a one-time token (Ed25519, valid for at most 60 seconds, usable once, only for
   the address you entered) and sends your browser to `<address>/login/ha?token=…`.
3. mail-analyzer checks the token and lets in the user an admin linked to your Home Assistant user.

## Setting it up

1. **Install and start** this app. Open it once: as long as no address is set it shows its
   **public key** and **your Home Assistant user id** (both also in the app's log).
2. **In mail-analyzer**, as admin, under *Settings → Security → Sign-in through Home Assistant*:
   - turn it on and paste the public key,
   - enter the address of mail-analyzer as your browser opens it, e.g. `https://mail.example.org`,
   - link your Home Assistant user id to your mail-analyzer user.
3. **In this app's configuration** enter the same address under *mail-analyzer address* and
   restart the app.

## Options

| Option | Meaning |
|---|---|
| `mail_analyzer_url` | Address of mail-analyzer, exactly as entered there: scheme, host, optional port; no path, no trailing `/`. Your browser must be able to open it. |
| `open_in` | `window` (default): mail-analyzer replaces Home Assistant in this window (back returns to the page before). `tab`: a button opens it in a new tab – in browsers only; the Home Assistant app always uses `window` (its new tabs have no Home Assistant session). |
| `start_page` | Optional page to open after signing in, e.g. `/status`. |

## Good to know

- **The address must be reachable from your browser.** If mail-analyzer listens only on
  `127.0.0.1` of its computer, the hand-over works only in a browser on that computer
  (`http://localhost:<port>`). For phones and other computers put mail-analyzer behind a reverse
  proxy with HTTPS.
- **Only as strong as your Home Assistant sign-in.** Home Assistant sessions last long, and every
  Home Assistant admin can install apps and could sign tokens. Turn on two-factor authentication
  for every Home Assistant admin and keep the default "one factor" in mail-analyzer.
- **Who sees the panel:** only Home Assistant admins (`panel_admin`). mail-analyzer lets in only
  linked users in any case.
- **New key:** delete `ed25519_private.pem` from the app's data (or reinstall the app) and enter
  the new public key in mail-analyzer. The old key stops working at once.
- **On the phone (Home Assistant app):** passkeys do not work inside the Home Assistant app –
  Apple allows them in an app's web view only for the app's own domains. Use the one-time code
  there, or save mail-analyzer to the home screen from Safari (Android: Chrome) and use passkeys
  there. Switching to the authenticator app and back may reload the Home Assistant app: open the
  panel again and enter a fresh code. The blue Home Assistant logo between the pages is the app's
  loading screen.
- The app never logs tokens. It refuses requests that do not come from the Supervisor, that carry
  no Home Assistant user or that another website starts.
