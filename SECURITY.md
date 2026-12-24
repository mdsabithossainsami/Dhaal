# Found a security problem?

Please do not write it in a public issue. Send an email to **mr.sabit.hosen.sami@proton.me** with what you found and how to see it. I will answer as soon as I can.

## What Dhaal protects, and what it does not

- It stops known malware, phishing and scam servers, and warns about addresses and downloads that pretend to be something else. It is **not an antivirus**: it does not look into files on the PC, and a program can go around the Windows proxy setting.
- Bank, payment, sign-in and government sites stay sealed ([sensitive.rs](src/sensitive.rs)).
- Dhaal's certificate is not valid for the banks, payment and government sites on the built-in list ([ca.rs](src/ca.rs)). It has no such limit for sign-in, password and health sites, such as Google's sign-in, Bitwarden or Proton: Dhaal does not open the ones on its list, but a stolen key could be misused for them.
- The key of the certificate is encrypted for your Windows account. A program that already runs with your account could still get at it.
- On Linux there is no such encryption: the key is a file that only your user account can read, like an SSH key.
- Linux, `dhaal dns on`: the name service runs as a user of its own without any rights but to answer on port 53. It takes orders only from root and from the user who switched it on. With `dhaal lan on` it answers private addresses only, never the internet. Your questions go on to the same name servers as before, unencrypted as before.
- An update that needs an administrator is checked a second time by the part that runs as administrator, on a copy nobody else can change.
- The proxy listens on this PC only (`127.0.0.1`), and web pages cannot use it to reach your router or other devices at home. The two exceptions are names made for just that, `plex.direct` and `ui.direct`.

## Versions

Only the [newest version](../../releases/latest) gets fixes. Dhaal updates itself, and it installs an update only if the file carries the signature of Dhaal's own key ([updater.rs](src/updater.rs)).
