package app.wifidoctor.phone;

import android.Manifest;
import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.view.WindowManager;
import android.webkit.WebResourceRequest;
import android.webkit.WebView;
import android.webkit.WebViewClient;

/** One screen: a local page (assets/index.html) on top of {@link Probe}. */
public class MainActivity extends Activity {
    private WebView web;
    private Probe probe;
    private boolean asked;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        probe = new Probe(getApplicationContext());
        web = new WebView(this);
        web.getSettings().setJavaScriptEnabled(true);
        web.getSettings().setTextZoom(100);
        web.setBackgroundColor(0xff111111); // no white flash before the page is drawn
        web.setWebViewClient(new WebViewClient() {
            // The page is part of the app. Nothing else may ever load next to the bridge.
            @Override
            public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest r) {
                return true;
            }
        });
        web.addJavascriptInterface(new Bridge(this, probe), "Phone");
        web.loadUrl("file:///android_asset/index.html");
        setContentView(web);
        probe.start();
    }

    @Override
    protected void onResume() {
        super.onResume();
        web.onResume();
        if (!asked && !hasLocation()) {
            asked = true;
            askLocation();
        }
    }

    @Override
    protected void onPause() {
        web.evaluateJavascript("window.saveNow&&saveNow()", null);
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        probe.stop();
        web.destroy();
        super.onDestroy();
    }

    @Override
    public void onBackPressed() {
        moveTaskToBack(true); // never throw measurements away by accident
    }

    boolean hasLocation() {
        return checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED;
    }

    void askLocation() {
        requestPermissions(new String[] {Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION}, 1);
    }

    void open(String what) {
        String a;
        if ("location".equals(what)) a = Settings.ACTION_LOCATION_SOURCE_SETTINGS;
        else if ("developer".equals(what)) a = Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS;
        else if ("wifi".equals(what)) a = Settings.ACTION_WIFI_SETTINGS;
        else a = Settings.ACTION_APPLICATION_DETAILS_SETTINGS;
        Intent i = new Intent(a);
        if (a.equals(Settings.ACTION_APPLICATION_DETAILS_SETTINGS)) i.setData(Uri.parse("package:" + getPackageName()));
        try {
            startActivity(i);
        } catch (ActivityNotFoundException e) {
            startActivity(new Intent(Settings.ACTION_SETTINGS));
        }
    }

    void share(String text) {
        Intent i = new Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, text)
                .putExtra(Intent.EXTRA_SUBJECT, "Wi-Fi Doctor phone report");
        startActivity(Intent.createChooser(i, "Share report"));
    }

    static String device() {
        return Build.MANUFACTURER + " " + Build.MODEL + ", Android " + Build.VERSION.RELEASE + " (API " + Build.VERSION.SDK_INT + ")";
    }
}
