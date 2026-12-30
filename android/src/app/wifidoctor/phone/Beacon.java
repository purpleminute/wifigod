package app.wifidoctor.phone;

import java.nio.ByteBuffer;

/** Details from the raw beacon that Android does not offer directly. No Android classes, so it can be tested anywhere. */
final class Beacon {
    int util = -1;
    int stations = -1;
    String pmf = "";
    boolean ft;
    String standard = "";

    void element(int id, int ext, ByteBuffer src) {
        ByteBuffer d = src.duplicate();
        d.rewind();
        byte[] b = new byte[d.remaining()];
        d.get(b);
        if (id == 11 && b.length >= 5) {
            stations = (b[0] & 255) | (b[1] & 255) << 8;
            util = (b[2] & 255) * 100 / 255;
        } else if (id == 48) {
            rsn(b);
        } else if (id == 54) {
            ft = true;
        } else if (id == 45 && standard.isEmpty()) {
            standard = "Wi-Fi 4";
        } else if (id == 191 && (standard.isEmpty() || standard.equals("Wi-Fi 4"))) {
            standard = "Wi-Fi 5";
        } else if (id == 255 && ext == 35 && !standard.equals("Wi-Fi 7")) {
            standard = "Wi-Fi 6";
        } else if (id == 255 && ext == 108) {
            standard = "Wi-Fi 7";
        }
    }

    private void rsn(byte[] b) {
        int p = 6; // version, group cipher
        for (int i = 0; i < 2; i++) { // pairwise ciphers, then key management
            if (b.length < p + 2) return;
            p += 2 + 4 * ((b[p] & 255) | (b[p + 1] & 255) << 8);
        }
        pmf = "off";
        if (b.length < p + 2) return;
        if ((b[p] & 0x40) != 0) pmf = "required";
        else if ((b[p] & 0x80) != 0) pmf = "optional";
    }

    /** Security from Android's own summary, e.g. "[WPA2-PSK-CCMP][RSN-PSK+SAE-CCMP][ESS][MFPC]". */
    static String security(String c) {
        if (c == null) return "?";
        boolean sae = c.contains("SAE");
        boolean psk = c.contains("PSK");
        boolean old = c.contains("[WPA-");
        if (c.contains("EAP")) return "Enterprise";
        if (sae) return psk ? "WPA2+WPA3" : "WPA3";
        if (c.contains("WPA2") || c.contains("RSN-PSK")) return old ? "WPA+WPA2" : "WPA2";
        if (old) return "WPA (old)";
        if (c.contains("WEP")) return "WEP (broken)";
        return c.contains("OWE") ? "Open (encrypted)" : "Open";
    }
}
