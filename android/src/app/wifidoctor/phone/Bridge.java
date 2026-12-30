package app.wifidoctor.phone;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.webkit.JavascriptInterface;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import org.json.JSONObject;

/** What the page can call. Every method runs on a background thread. */
final class Bridge {
    private final MainActivity act;
    private final Probe probe;

    Bridge(MainActivity a, Probe p) {
        act = a;
        probe = p;
    }

    /** New samples, events and scans since the last call, plus the current state. */
    @JavascriptInterface
    public String poll() {
        try {
            JSONObject o = probe.drain();
            o.put("permission", act.hasLocation());
            o.put("device", MainActivity.device());
            return o.toString();
        } catch (Exception e) {
            return "{\"error\":" + JSONObject.quote(String.valueOf(e)) + "}";
        }
    }

    @JavascriptInterface
    public boolean scan() {
        return probe.scan();
    }

    @JavascriptInterface
    public String joinTest(int rounds) {
        return probe.startJoinTest(Math.max(1, Math.min(20, rounds)));
    }

    @JavascriptInterface
    public void stopJoinTest() {
        probe.stopJoinTest();
    }

    @JavascriptInterface
    public void setExtraTarget(String ip) {
        probe.setExtraTarget(ip);
    }

    @JavascriptInterface
    public void open(final String what) {
        act.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if ("permission".equals(what)) act.askLocation();
                else act.open(what);
            }
        });
    }

    @JavascriptInterface
    public void copy(String text) {
        ClipboardManager c = (ClipboardManager) act.getSystemService(Context.CLIPBOARD_SERVICE);
        c.setPrimaryClip(ClipData.newPlainText("Wi-Fi Doctor", text));
    }

    @JavascriptInterface
    public void share(final String text) {
        act.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                act.share(text);
            }
        });
    }

    @JavascriptInterface
    public synchronized boolean save(String s) {
        File tmp = new File(act.getFilesDir(), "session.tmp");
        try (FileOutputStream f = new FileOutputStream(tmp)) {
            f.write(s.getBytes("UTF-8"));
        } catch (IOException e) {
            return false;
        }
        return tmp.renameTo(new File(act.getFilesDir(), "session.json"));
    }

    @JavascriptInterface
    public synchronized String load() {
        File f = new File(act.getFilesDir(), "session.json");
        if (!f.exists()) return "";
        byte[] b = new byte[(int) f.length()];
        try (FileInputStream in = new FileInputStream(f)) {
            int n = 0;
            while (n < b.length) {
                int k = in.read(b, n, b.length - n);
                if (k < 0) break;
                n += k;
            }
            return new String(b, 0, n, "UTF-8");
        } catch (IOException e) {
            return "";
        }
    }
}
