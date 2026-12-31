package mw.savlink.android;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.IBinder;

import org.json.JSONArray;
import java.net.DatagramPacket;
import java.net.InetAddress;
import java.net.MulticastSocket;
import java.net.NetworkInterface;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;

public final class SavLinkShareService extends Service {
    static final String ACTION_START = "mw.savlink.android.action.START_SHARING";
    static final String ACTION_UPDATE = "mw.savlink.android.action.UPDATE_FOLDERS";
    static final String ACTION_STATUS = "mw.savlink.android.action.SHARE_STATUS";
    static final String EXTRA_STATUS = "status";
    private static final String CHANNEL_ID = "savlink_sharing";
    private static final int NOTIFICATION_ID = 45825;
    private static final String DISCOVERY_GROUP = "239.255.42.99";
    private static final int DISCOVERY_PORT = 45821;
    private static final int SHARE_PORT = 45825;

    private SavLinkShareServer server;
    private android.os.PowerManager.WakeLock wakeLock;
    private WifiManager.WifiLock wifiLock;
    private AndroidIdentity identity;
    private volatile boolean discoveryRunning;
    private MulticastSocket discoverySocket;
    private WifiManager.MulticastLock multicastLock;

    @Override public void onCreate() {
        super.onCreate();
        createNotificationChannel();
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? ACTION_START : intent.getAction();
        if (ACTION_UPDATE.equals(action)) {
            if (server != null) server.updateTrees(loadTrees());
            return START_STICKY;
        }
        if (!getPreferences().getBoolean("sharing_enabled", false) &&
                !ACTION_START.equals(action)) {
            stopSelf();
            return START_NOT_STICKY;
        }

        startForeground(NOTIFICATION_ID, buildNotification("Starting secure phone sharing…"));
        getPreferences().edit().putBoolean("sharing_enabled", true).apply();
        startSharing();
        return START_STICKY;
    }

    private void startSharing() {
        if (server != null) return;
        List<Uri> trees = loadTrees();
        if (trees.isEmpty() && !FullStorage.enabled(this)) {
            publishStatus("Sharing not started: add at least one folder first.");
            getPreferences().edit().putBoolean("sharing_enabled", false).apply();
            stopSelf();
            return;
        }
        try {
            identity = new AndroidIdentity(this);
            server = new SavLinkShareServer(this, identity, trees, message -> {
                publishStatus(message);
                updateNotification(message);
                if (message.startsWith("Share server stopped:")) {
                    getPreferences().edit().putBoolean("sharing_enabled", false).apply();
                    stopSelf();
                }
            });
            server.start();
            android.os.PowerManager power = (android.os.PowerManager)getSystemService(POWER_SERVICE);
            wakeLock = power.newWakeLock(android.os.PowerManager.PARTIAL_WAKE_LOCK, "SavLink:sharing");
            wakeLock.acquire();
            wifiLock = ((WifiManager)getApplicationContext().getSystemService(WIFI_SERVICE))
                .createWifiLock(WifiManager.WIFI_MODE_FULL_HIGH_PERF, "SavLink:sharing");
            wifiLock.acquire();
            startDiscoveryAnnouncements();
        } catch (Exception e) {
            publishStatus("Sharing failed to start: " + e.getMessage());
            getPreferences().edit().putBoolean("sharing_enabled", false).apply();
            stopSelf();
        }
    }

    private void startDiscoveryAnnouncements() {
        if (discoveryRunning) return;
        discoveryRunning = true;
        WifiManager wifi = (WifiManager)getApplicationContext().getSystemService(WIFI_SERVICE);
        multicastLock = wifi.createMulticastLock("savlink-background-discovery");
        multicastLock.setReferenceCounted(false);
        multicastLock.acquire();
        new Thread(() -> {
            try {
                InetAddress group = InetAddress.getByName(DISCOVERY_GROUP);
                discoverySocket = new MulticastSocket();
                                String model = Build.MODEL == null ? "Android" : Build.MODEL.replace("|", "_");
                byte[] bytes = ("SAVLINK/1|" + identity.id() + "|" + model + "|" + SHARE_PORT)
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8);
                DatagramPacket packet = new DatagramPacket(bytes, bytes.length, group, DISCOVERY_PORT);
                while (discoveryRunning && !discoverySocket.isClosed()) {
                    for (NetworkInterface n : java.util.Collections.list(NetworkInterface.getNetworkInterfaces())) {
                        try {
                            if (!n.isUp() || n.isLoopback() || !n.supportsMulticast()) continue;
                            discoverySocket.setNetworkInterface(n);
                            discoverySocket.send(packet);
                        } catch (java.io.IOException ignored) { }
                    }
                    Thread.sleep(2000);
                }
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            } catch (Exception e) {
                if (discoveryRunning) publishStatus("Background discovery error: " + e.getMessage());
            } finally {
                discoveryRunning = false;
                if (discoverySocket != null) {
                    discoverySocket.close();
                    discoverySocket = null;
                }
                if (multicastLock != null && multicastLock.isHeld()) multicastLock.release();
                multicastLock = null;
            }
        }, "SavLink-Background-Discovery").start();
    }

    private NetworkInterface chooseInterface() {
        try {
            Enumeration<NetworkInterface> all = NetworkInterface.getNetworkInterfaces();
            while (all.hasMoreElements()) {
                NetworkInterface n = all.nextElement();
                if (n.isUp() && !n.isLoopback() && n.supportsMulticast()) return n;
            }
        } catch (Exception ignored) { }
        return null;
    }

    private void stopDiscoveryAnnouncements() {
        discoveryRunning = false;
        if (discoverySocket != null) discoverySocket.close();
    }

    private List<Uri> loadTrees() {
        List<Uri> result = new ArrayList<>();
        String json = getPreferences().getString("folder_uris", null);
        if (json == null) return result;
        try {
            JSONArray array = new JSONArray(json);
            for (int i = 0; i < array.length(); i++) result.add(Uri.parse(array.getString(i)));
        } catch (Exception e) {
            publishStatus("Saved folder list could not be read: " + e.getMessage());
        }
        return result;
    }

    private SharedPreferences getPreferences() {
        return getSharedPreferences("savlink", MODE_PRIVATE);
    }

    private void publishStatus(String status) {
        Intent update = new Intent(ACTION_STATUS).setPackage(getPackageName());
        update.putExtra(EXTRA_STATUS, status);
        sendBroadcast(update);
    }

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationChannel channel = new NotificationChannel(
                CHANNEL_ID, "SavLink sharing", NotificationManager.IMPORTANCE_LOW);
            channel.setDescription("Shows when this phone is sharing storage with trusted devices");
            getSystemService(NotificationManager.class).createNotificationChannel(channel);
        }
    }

    private Notification buildNotification(String status) {
        Intent open = new Intent(this, MainActivity.class);
        PendingIntent pending = PendingIntent.getActivity(this, 0, open,
            PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        return new Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_upload)
            .setContentTitle("SavLink is sharing")
            .setContentText(status)
            .setContentIntent(pending)
            .setCategory(Notification.CATEGORY_SERVICE)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .build();
    }

    private void updateNotification(String status) {
        NotificationManager manager = getSystemService(NotificationManager.class);
        manager.notify(NOTIFICATION_ID, buildNotification(status));
    }

    @Override public void onDestroy() {
        stopDiscoveryAnnouncements();
        if (wakeLock != null && wakeLock.isHeld()) wakeLock.release();
        if (wifiLock != null && wifiLock.isHeld()) wifiLock.release();
        if (server != null) {
            server.stop();
            server = null;
        }
        getPreferences().edit().putBoolean("sharing_enabled", false).apply();
        stopForeground(STOP_FOREGROUND_REMOVE);
        publishStatus("Share server stopped");
        super.onDestroy();
    }

    @Override public IBinder onBind(Intent intent) { return null; }
}
