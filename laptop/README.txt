Wi-Fi Doctor

START ON LINUX
  tar xzf wifi-doctor-1.3.2-linux.tar.gz
  cd wifi-doctor-1.3.2
  sudo setcap cap_net_bind_service+ep ./wifi-doctor   (after every update, for the DHCP test)
  ./wifi-doctor
  Then open http://127.0.0.1:8377/ if the browser does not open by itself.

  Needs NetworkManager for fresh Wi-Fi scans and the ping command. Most desktop
  distributions have both. If the "Wi-Fi notes" of the report stay empty, your user may
  not read the system log: sudo usermod -aG systemd-journal $USER, then log in again.

  Close an older copy first (Ctrl+C in its window). The page shows the version at the top.

START ON WINDOWS
  Unpack the zip and start wifi-doctor.exe. Windows warns about an unknown publisher:
  More info > Run anyway. Allow it in the firewall for private networks.
  Turn on location access, otherwise Windows hides Wi-Fi details:
  Settings > Privacy & security > Location, including desktop apps.

TRY IT WITHOUT A NETWORK
  ./wifi-doctor -demo      invented data, nothing is saved

AT THE HOUSE
  1. Laptop on the Wi-Fi, no cable. Start the app and leave it running.
  2. "Networks nearby": tick every network name that is yours.
  3. "Router and access point": log in to the FRITZ!Box, then to the repeater with its own
     address, then to the Ubiquiti if you have its device login. Leave "Read again every
     minute" ticked. In the FRITZ!Box, two things must be on:
       Heimnetz > Netzwerk > Netzwerkeinstellungen > "Zugriff für Anwendungen zulassen"
       System > Ereignisse > Zusätzliche WLAN-Informationen > "An- und Abmeldungen
       protokollieren" (off by default)
     "Who dropped when" then shows every device of the house: joins, drops and refusals with
     the reason the box gives. After a restart of the app you have to log in again.
  4. "Signal map": measure two metres from each box first, then every room.
  5. Plug the laptop into the LAN sockets and measure there too.
  6. Leave it running for some hours on Wi-Fi, then an hour on a LAN cable at the FRITZ!Box.
  7. "Report for Claude": fill in the questions, copy the report, paste it into the chat.

The app only reads. It changes no settings. Passwords stay in memory and are never saved. Measurements stay
on the laptop in the folder WiFiDoctor in your home folder.
