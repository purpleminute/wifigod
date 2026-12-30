package app.wifidoctor.phone;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.location.LocationManager;
import android.net.ConnectivityManager;
import android.net.DhcpInfo;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkInfo;
import android.net.NetworkRequest;
import android.net.wifi.ScanResult;
import android.net.wifi.SupplicantState;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.SystemClock;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** Reads everything about the Wi-Fi that Android lets an app read. */
@SuppressWarnings("deprecation")
final class Probe {
    private static final int LOST = -1;
    private static final int NOT_MEASURED = -2;
    private static final Pattern TIME = Pattern.compile("time[=<]([0-9.]+)");
    private static final Pattern IPV4 = Pattern.compile("\\d{1,3}(\\.\\d{1,3}){3}");

    private final Context ctx;
    private final WifiManager wifi;
    private final ConnectivityManager conn;
    private final ExecutorService pool = Executors.newCachedThreadPool();
    private final Object lock = new Object();
    private JSONArray samples = new JSONArray();
    private JSONArray events = new JSONArray();
    private JSONArray joins = new JSONArray();
    private JSONObject scan;
    private volatile boolean running;
    private volatile boolean joinRun;
    private volatile boolean wifiUp;
    private volatile Network wifiNet;
    private volatile String extra = "";
    private volatile String lastSupplicant = "";
    private volatile String lastDetailed = "";
    private volatile String joinStatus = "";
    private long lastScan;

    Probe(Context c) {
        ctx = c;
        wifi = (WifiManager) c.getSystemService(Context.WIFI_SERVICE);
        conn = (ConnectivityManager) c.getSystemService(Context.CONNECTIVITY_SERVICE);
    }

    // ---- life cycle

    private final BroadcastReceiver receiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context c, Intent i) {
            String a = i.getAction();
            if (WifiManager.SCAN_RESULTS_AVAILABLE_ACTION.equals(a)) {
                readScan(i.getBooleanExtra(WifiManager.EXTRA_RESULTS_UPDATED, true));
            } else if (WifiManager.SUPPLICANT_STATE_CHANGED_ACTION.equals(a)) {
                SupplicantState s = i.getParcelableExtra(WifiManager.EXTRA_NEW_STATE);
                int err = i.getIntExtra(WifiManager.EXTRA_SUPPLICANT_ERROR, 0);
                String n = String.valueOf(s);
                if (err != 0) event("autherror", "Android reports an authentication error (code " + err + ")");
                if (!n.equals(lastSupplicant) && !"SCANNING".equals(n)) {
                    lastSupplicant = n;
                    event("state", "Radio: " + n);
                }
            } else if (WifiManager.NETWORK_STATE_CHANGED_ACTION.equals(a)) {
                NetworkInfo n = i.getParcelableExtra(WifiManager.EXTRA_NETWORK_INFO);
                String d = n == null ? "" : String.valueOf(n.getDetailedState());
                if (n != null && !d.equals(lastDetailed)) {
                    lastDetailed = d;
                    event("state", "Network: " + d + (n.getReason() == null ? "" : " (" + n.getReason() + ")"));
                }
            }
        }
    };

    private final ConnectivityManager.NetworkCallback callback = new ConnectivityManager.NetworkCallback() {
        @Override
        public void onAvailable(Network n) {
            wifiNet = n;
            wifiUp = true;
            event("up", "Wi-Fi is ready to use");
        }

        @Override
        public void onLost(Network n) {
            if (n.equals(wifiNet)) {
                wifiNet = null;
                wifiUp = false;
                event("down", "Wi-Fi connection lost");
            }
        }
    };

    void start() {
        running = true;
        IntentFilter f = new IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION);
        f.addAction(WifiManager.SUPPLICANT_STATE_CHANGED_ACTION);
        f.addAction(WifiManager.NETWORK_STATE_CHANGED_ACTION);
        ctx.registerReceiver(receiver, f);
        conn.registerNetworkCallback(new NetworkRequest.Builder().addTransportType(NetworkCapabilities.TRANSPORT_WIFI).build(), callback);
        loop(new Runnable() {
            @Override
            public void run() {
                sample();
            }
        }, 1000);
        loop(new Runnable() {
            @Override
            public void run() {
                long wait = throttled() ? 31000 : 6000;
                if (!joinRun && SystemClock.elapsedRealtime() - lastScan >= wait) scan();
            }
        }, 1000);
    }

    void stop() {
        running = false;
        joinRun = false;
        ctx.unregisterReceiver(receiver);
        conn.unregisterNetworkCallback(callback);
        pool.shutdown();
    }

    private void loop(final Runnable r, final long every) {
        Thread t = new Thread(new Runnable() {
            @Override
            public void run() {
                while (running) {
                    long t0 = SystemClock.elapsedRealtime();
                    try {
                        r.run();
                    } catch (RuntimeException e) {
                        if (running) event("error", "Internal error: " + e);
                    }
                    SystemClock.sleep(Math.max(50, every - (SystemClock.elapsedRealtime() - t0)));
                }
            }
        });
        t.setDaemon(true);
        t.start();
    }

    private void event(String kind, String text) {
        try {
            JSONObject o = new JSONObject().put("t", System.currentTimeMillis()).put("kind", kind).put("text", text);
            synchronized (lock) {
                if (events.length() < 5000) events.put(o);
            }
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
    }

    // ---- once a second: signal, radio in use, pings

    private void sample() {
        final String gw = ip(dhcp().gateway);
        Future<Double> router = ping(wifiUp ? gw : "");
        Future<Double> net = ping(wifiUp ? "1.1.1.1" : "");
        Future<Double> other = ping(wifiUp ? extra : "");
        try {
            JSONObject o = link();
            o.put("t", System.currentTimeMillis());
            o.put("router", get(router));
            o.put("net", get(net));
            o.put("extra", get(other));
            synchronized (lock) {
                if (samples.length() < 7200) samples.put(o);
            }
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
    }

    private static double get(Future<Double> f) {
        try {
            return f.get(3, TimeUnit.SECONDS);
        } catch (Exception e) {
            f.cancel(true);
            return LOST;
        }
    }

    private Future<Double> ping(final String ip) {
        return pool.submit(new Callable<Double>() {
            @Override
            public Double call() throws Exception {
                return ip.isEmpty() || ip.equals("0.0.0.0") ? NOT_MEASURED : answer(ip);
            }
        });
    }

    /**
     * Time until the address answers over the Wi-Fi. Android sends the ping command out through mobile data (or a VPN)
     * whenever it prefers that over the Wi-Fi, so then a connection tied to the Wi-Fi is timed instead.
     */
    private double answer(String ip) throws Exception {
        Network w = wifiNet;
        if (w == null || w.equals(conn.getActiveNetwork())) return pingNow(ip);
        for (int port : new int[] {80, 443}) {
            long t0 = System.nanoTime();
            try (Socket s = w.getSocketFactory().createSocket()) {
                s.connect(new InetSocketAddress(ip, port), 1200);
                return (System.nanoTime() - t0) / 1e6;
            } catch (ConnectException e) {
                if (String.valueOf(e.getMessage()).contains("ECONNREFUSED")) return (System.nanoTime() - t0) / 1e6; // it is there
                return LOST;
            } catch (SocketTimeoutException e) {
                // try the next port
            } catch (IOException e) {
                return LOST;
            }
        }
        return LOST;
    }

    private static double pingNow(String ip) throws Exception {
        Process p = new ProcessBuilder("/system/bin/ping", "-n", "-c", "1", "-W", "1", ip).redirectErrorStream(true).start();
        try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
            for (String l; (l = r.readLine()) != null; ) {
                Matcher m = TIME.matcher(l);
                if (m.find()) return Double.parseDouble(m.group(1));
            }
        } finally {
            p.destroy();
        }
        return LOST;
    }

    private JSONObject link() throws JSONException {
        JSONObject o = new JSONObject();
        WifiInfo i = wifi.getConnectionInfo();
        boolean on = i != null && i.getNetworkId() != -1 || wifiUp;
        o.put("connected", on && i != null && i.getRssi() > -127);
        if (i == null) return o;
        o.put("state", String.valueOf(i.getSupplicantState()));
        String b = i.getBSSID();
        o.put("bssid", b == null || b.equals("02:00:00:00:00:00") ? "" : b);
        o.put("ssid", ssid(i.getSSID()));
        o.put("rssi", i.getRssi());
        o.put("freq", i.getFrequency());
        o.put("speed", i.getLinkSpeed());
        if (Build.VERSION.SDK_INT >= 29) {
            o.put("tx", i.getTxLinkSpeedMbps());
            o.put("rx", i.getRxLinkSpeedMbps());
        }
        return o;
    }

    private static String ssid(String s) {
        if (s == null || s.equals("<unknown ssid>")) return "";
        return s.length() > 1 && s.startsWith("\"") && s.endsWith("\"") ? s.substring(1, s.length() - 1) : s;
    }

    private DhcpInfo dhcp() {
        DhcpInfo d = wifi.getDhcpInfo();
        return d == null ? new DhcpInfo() : d;
    }

    static String ip(int v) {
        return (v & 255) + "." + (v >> 8 & 255) + "." + (v >> 16 & 255) + "." + (v >>> 24);
    }

    void setExtraTarget(String s) {
        extra = s != null && IPV4.matcher(s.trim()).matches() ? s.trim() : "";
    }

    // ---- scans

    boolean throttled() {
        if (Build.VERSION.SDK_INT >= 30) return wifi.isScanThrottleEnabled();
        return Build.VERSION.SDK_INT >= 28;
    }

    boolean scan() {
        lastScan = SystemClock.elapsedRealtime();
        try {
            return wifi.startScan();
        } catch (SecurityException e) {
            return false;
        }
    }

    private void readScan(boolean fresh) {
        List<ScanResult> l;
        try {
            l = wifi.getScanResults();
        } catch (SecurityException e) {
            return;
        }
        try {
            JSONArray a = new JSONArray();
            long now = SystemClock.elapsedRealtimeNanos() / 1000;
            for (ScanResult r : l) {
                Beacon b = new Beacon();
                if (Build.VERSION.SDK_INT >= 30) {
                    for (ScanResult.InformationElement e : r.getInformationElements()) b.element(e.getId(), e.getIdExt(), e.getBytes());
                }
                a.put(new JSONObject().put("ssid", r.SSID == null ? "" : r.SSID).put("bssid", r.BSSID).put("rssi", r.level).put("freq", r.frequency)
                        .put("width", width(r.channelWidth)).put("security", Beacon.security(r.capabilities)).put("pmf", b.pmf).put("ft", b.ft)
                        .put("util", b.util).put("stations", b.stations).put("standard", b.standard).put("age", Math.max(0, (now - r.timestamp) / 1000000)));
            }
            JSONObject o = new JSONObject().put("t", System.currentTimeMillis()).put("fresh", fresh).put("aps", a);
            synchronized (lock) {
                scan = o;
            }
        } catch (JSONException e) {
            throw new IllegalStateException(e);
        }
    }

    private static int width(int w) {
        switch (w) {
            case ScanResult.CHANNEL_WIDTH_40MHZ: return 40;
            case ScanResult.CHANNEL_WIDTH_80MHZ: return 80;
            case ScanResult.CHANNEL_WIDTH_160MHZ:
            case ScanResult.CHANNEL_WIDTH_80MHZ_PLUS_MHZ: return 160;
            case 5: return 320;
            default: return 20;
        }
    }

    // ---- join test: leave the Wi-Fi and join again, and time every stage

    String startJoinTest(final int rounds) {
        if (joinRun) return "The test is already running.";
        if (!wifiUp) return "Connect the phone to the Wi-Fi first.";
        joinRun = true;
        Thread t = new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    for (int i = 1; i <= rounds && joinRun && running; i++) {
                        joinStatus = "Round " + i + " of " + rounds;
                        if (!joinOnce(i)) break;
                        SystemClock.sleep(2500);
                    }
                } catch (JSONException e) {
                    throw new IllegalStateException(e);
                } finally {
                    if (!wifiUp) wifi.reconnect(); // never leave the phone offline
                    joinStatus = "";
                    joinRun = false;
                }
            }
        });
        t.setDaemon(true);
        t.start();
        return "";
    }

    void stopJoinTest() {
        joinRun = false;
    }

    private boolean joinOnce(int n) throws JSONException {
        WifiInfo before = wifi.getConnectionInfo();
        JSONObject o = new JSONObject().put("t", System.currentTimeMillis()).put("round", n).put("from", before == null ? "" : before.getBSSID());
        if (!wifi.disconnect() || !waitUp(false, 6000)) {
            wifi.reconnect();
            addJoin(o.put("result", "refused"));
            event("error", "This phone does not let the app leave the Wi-Fi, so the join test cannot run");
            return false;
        }
        SystemClock.sleep(1000);
        long t0 = SystemClock.elapsedRealtime();
        wifi.reconnect();
        long radio = -1, ready = -1, answer = -1;
        String stage = "";
        while (SystemClock.elapsedRealtime() - t0 < 30000 && running) {
            WifiInfo i = wifi.getConnectionInfo();
            SupplicantState s = i == null ? null : i.getSupplicantState();
            if (s != null && s != SupplicantState.SCANNING && s != SupplicantState.DISCONNECTED && s != SupplicantState.INACTIVE) stage = s.name();
            if (radio < 0 && s == SupplicantState.COMPLETED) radio = SystemClock.elapsedRealtime() - t0;
            if (ready < 0 && wifiUp) ready = SystemClock.elapsedRealtime() - t0;
            if (ready >= 0) {
                double p = LOST;
                try {
                    p = answer(ip(dhcp().gateway));
                } catch (Exception e) {
                    // counts as no answer
                }
                if (p >= 0) {
                    answer = SystemClock.elapsedRealtime() - t0;
                    break;
                }
            }
            SystemClock.sleep(100);
        }
        WifiInfo i = wifi.getConnectionInfo();
        o.put("radioMs", radio).put("readyMs", ready).put("answerMs", answer).put("lastStage", stage);
        o.put("bssid", i == null || i.getBSSID() == null ? "" : i.getBSSID()).put("rssi", i == null ? 0 : i.getRssi()).put("freq", i == null ? 0 : i.getFrequency());
        o.put("result", answer >= 0 ? "ok" : ready >= 0 ? "no answer" : radio >= 0 ? "no address" : "not joined");
        addJoin(o);
        return true;
    }

    private boolean waitUp(boolean want, long ms) {
        long end = SystemClock.elapsedRealtime() + ms;
        while (SystemClock.elapsedRealtime() < end) {
            if (wifiUp == want) return true;
            SystemClock.sleep(50);
        }
        return wifiUp == want;
    }

    private void addJoin(JSONObject o) {
        synchronized (lock) {
            joins.put(o);
        }
    }

    // ---- hand-over to the page

    JSONObject drain() throws JSONException {
        JSONObject o = new JSONObject();
        synchronized (lock) {
            o.put("samples", samples).put("events", events).put("joins", joins);
            if (scan != null) o.put("scan", scan);
            samples = new JSONArray();
            events = new JSONArray();
            joins = new JSONArray();
            scan = null;
        }
        LocationManager lm = (LocationManager) ctx.getSystemService(Context.LOCATION_SERVICE);
        o.put("locationOn", Build.VERSION.SDK_INT >= 28 ? lm.isLocationEnabled()
                : lm.isProviderEnabled(LocationManager.GPS_PROVIDER) || lm.isProviderEnabled(LocationManager.NETWORK_PROVIDER));
        o.put("wifiOn", wifi.isWifiEnabled()).put("wifiUp", wifiUp).put("throttled", throttled()).put("join", joinStatus);
        DhcpInfo d = dhcp();
        JSONObject n = new JSONObject().put("ip", ip(d.ipAddress)).put("gateway", ip(d.gateway)).put("dhcpServer", ip(d.serverAddress)).put("lease", d.leaseDuration);
        JSONArray dns = new JSONArray();
        Network w = wifiNet;
        LinkProperties lp = w == null ? null : conn.getLinkProperties(w);
        if (lp != null) {
            for (InetAddress a : lp.getDnsServers()) dns.put(a.getHostAddress());
            if (Build.VERSION.SDK_INT >= 28) n.put("privateDns", lp.isPrivateDnsActive());
        }
        NetworkCapabilities c = w == null ? null : conn.getNetworkCapabilities(w);
        n.put("validated", c != null && c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED));
        n.put("viaWifi", w != null && w.equals(conn.getActiveNetwork()));
        o.put("net", n.put("dns", dns));
        o.put("bands", new JSONObject().put("5", wifi.is5GHzBandSupported()).put("6", Build.VERSION.SDK_INT >= 30 && wifi.is6GHzBandSupported()));
        return o;
    }
}
