# Changelog

## 0.1.1

- In the Home Assistant app (iPhone, iPad, Android, Mac) mail-analyzer always opens in the same
  window, also with `open_in: tab`: a new tab of the app has no Home Assistant session, so the
  sign-in never arrived. Browsers keep the option.

## 0.1.0

- First version: sidebar panel through Ingress, one-time Ed25519 token for mail-analyzer's
  `/login/ha`, open in the same window or a new tab, optional start page.
