# Found a security problem?

Please do not write it in a public issue. Send an email to **mr.sabit.hosen.sami@proton.me** with what you found and how to see it. I will answer as soon as I can.

## What Dhaal protects, and what it does not

- It stops known malware, phishing and scam servers, and warns about addresses and downloads that pretend to be something else. It is **not an antivirus**: it does not look into files on the PC, and a program can go around the Windows proxy setting.
- Bank, payment, sign-in and government sites stay sealed ([sensitive.rs](src/sensitive.rs)), and Dhaal's certificate is not valid for the ones on the built-in list ([ca.rs](src/ca.rs)).
- The key of the certificate is encrypted for your Windows account. A program that already runs with your account could still get at it.
- The proxy listens on this PC only (`127.0.0.1`), and web pages cannot use it to reach your router or other devices at home. The two exceptions are names made for just that, `plex.direct` and `ui.direct`.

## Versions

Only the [newest version](../../releases/latest) gets fixes. Dhaal updates itself, and it installs an update only if the file carries the signature of Dhaal's own key ([updater.rs](src/updater.rs)).
