package mw.savlink.android;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.IntentFilter;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.net.wifi.WifiManager;
import android.os.Bundle;
import android.os.Build;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.CompoundButton;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import android.widget.Switch;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import org.json.JSONArray;

public final class MainActivity extends Activity {
    private static final int PICK_FOLDER=41;
    private static final String GROUP="239.255.42.99";
    private static final int PORT=45821;
    private static final int BG=0xff090e18, PANEL=0xff111b2b, PANEL2=0xff162338;
    private static final int TEXT=0xfff1f5fb, MUTED=0xff91a1b8, BLUE=0xff69a8ff, GREEN=0xff55d6a0;
    private final Map<String,String> peers=new LinkedHashMap<>();
    private final List<Uri> selectedTrees=new ArrayList<>();
    private TextView folderView,statusView,peersView,pairView,shareView,deviceView,heroStatus;
    private Button discoverButton,shareButton,pairButton;
    private Switch autoShareSwitch;
    private boolean waitForShareBeforeDiscovery;
    private volatile boolean running;
    private MulticastSocket socket;
    private WifiManager.MulticastLock lock;
    private String deviceId;
    private AndroidIdentity identity;
    private boolean shareRequested;
    private final BroadcastReceiver shareStatusReceiver = new BroadcastReceiver() {
        @Override public void onReceive(Context context, Intent intent) {
            String message=intent.getStringExtra(SavLinkShareService.EXTRA_STATUS);
            if(message==null)return;
            if(shareView!=null)shareView.setText(message);
            if(heroStatus!=null) heroStatus.setText(message.startsWith("Phone share server listening") ? "Sharing is active" : message);
            if(message.startsWith("Phone share server listening on port")) beginDiscoveryWhenReady();
            if(message.startsWith("Share server stopped") ||
               message.startsWith("Sharing failed") ||
               message.startsWith("Sharing not started")) {
                shareRequested=false;
                if(shareButton!=null)shareButton.setText("Start sharing");
            }
        }
    };

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().setStatusBarColor(BG);
        getWindow().setNavigationBarColor(BG);
        getWindow().getDecorView().setSystemUiVisibility(0);
        SharedPreferences prefs=getSharedPreferences("savlink",MODE_PRIVATE);
        try { identity=new AndroidIdentity(this); deviceId=identity.id(); }
        catch(Exception e) { deviceId=prefs.getString("device_id","Unavailable"); }

        ScrollView scroll=new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(BG);
        LinearLayout page=new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setPadding(dp(20),dp(20),dp(20),dp(30));
        scroll.addView(page);

        LinearLayout brand=new LinearLayout(this);
        brand.setGravity(Gravity.CENTER_VERTICAL);
        brand.setOrientation(LinearLayout.HORIZONTAL);
        TextView mark=text("S",23,Color.WHITE,true);
        mark.setGravity(Gravity.CENTER);
        mark.setBackground(round(BLUE,dp(15)));
        brand.addView(mark,new LinearLayout.LayoutParams(dp(48),dp(48)));
        LinearLayout brandWords=new LinearLayout(this);
        brandWords.setOrientation(LinearLayout.VERTICAL);
        brandWords.setPadding(dp(13),0,0,0);
        brandWords.addView(text("SAVLINK",19,TEXT,true));
        brandWords.addView(text("YOUR STORAGE. YOUR NETWORK.",10,MUTED,true));
        brand.addView(brandWords,new LinearLayout.LayoutParams(0,-2,1));
        TextView version=text("ANDROID 0.3",10,BLUE,true);
        version.setPadding(dp(10),dp(7),dp(10),dp(7));
        version.setBackground(round(0xff172b46,dp(20)));
        brand.addView(version);
        page.addView(brand);
        addSpace(page,dp(25));

        page.addView(text("Your devices,\none connected space.",29,TEXT,true));
        addSpace(page,dp(7));
        page.addView(text("Share folders from this phone with your Windows PC over your local network.",14,MUTED,false));
        addSpace(page,dp(18));

        LinearLayout hero=card(page);
        TextView eyebrow=text("PHONE STATUS",10,BLUE,true);
        hero.addView(eyebrow);
        heroStatus=text("Ready — choose folders to share",18,TEXT,true);
        heroStatus.setPadding(0,dp(8),0,dp(7));
        hero.addView(heroStatus);
        deviceView=text("DEVICE  "+deviceId,10,MUTED,false);
        deviceView.setTextIsSelectable(true);
        hero.addView(deviceView);
        addSpace(page,dp(22));

        sectionHeading(page,"Shared folders","Choose exactly what your PC can access.");
        LinearLayout folders=card(page);
        folderView=text("No folders selected yet",13,MUTED,false);
        folderView.setPadding(0,0,0,dp(13));
        folders.addView(folderView);
        LinearLayout folderActions=horizontal();
        Button choose=actionButton("＋  Add folder",true);
        Button manage=actionButton("Manage",false);
        folderActions.addView(choose,new LinearLayout.LayoutParams(0,dp(48),1));
        LinearLayout.LayoutParams manageParams=new LinearLayout.LayoutParams(0,dp(48),1);
        manageParams.leftMargin=dp(9);
        folderActions.addView(manage,manageParams);
        folders.addView(folderActions);
        choose.setOnClickListener(v -> {
            Intent i=new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE);
            i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION|Intent.FLAG_GRANT_WRITE_URI_PERMISSION|Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION);
            startActivityForResult(i,PICK_FOLDER);
        });
        manage.setOnClickListener(v -> manageFolders());
        addSpace(page,dp(12));

        LinearLayout autoCard=card(page);
        LinearLayout autoRow=horizontal();
        LinearLayout autoWords=new LinearLayout(this);
        autoWords.setOrientation(LinearLayout.VERTICAL);
        autoWords.addView(text("Auto-start sharing",15,TEXT,true));
        autoWords.addView(text("Start the share service when SavLink opens.",12,MUTED,false));
        autoRow.addView(autoWords,new LinearLayout.LayoutParams(0,-2,1));
        autoShareSwitch=new Switch(this);
        autoShareSwitch.setButtonTintList(android.content.res.ColorStateList.valueOf(BLUE));
        autoShareSwitch.setChecked(prefs.getBoolean("auto_share",false));
        autoRow.addView(autoShareSwitch);
        autoCard.addView(autoRow);
        autoShareSwitch.setOnCheckedChangeListener((view,enabled)->{
            prefs.edit().putBoolean("auto_share",enabled).apply();
            if(enabled) startShareServer(); else stopShareServer();
        });
        addSpace(page,dp(22));

        sectionHeading(page,"Nearby devices","Discover SavLink devices on this network.");
        LinearLayout discovery=card(page);
        statusView=text("Discovery is starting…",13,MUTED,false);
        discovery.addView(statusView);
        peersView=text("No other devices found yet.",13,TEXT,false);
        peersView.setPadding(0,dp(9),0,dp(12));
        discovery.addView(peersView);
        discoverButton=actionButton("Stop discovery",false);
        discovery.addView(discoverButton,new LinearLayout.LayoutParams(-1,dp(46)));
        discoverButton.setOnClickListener(v -> { if(running)stopDiscovery();else startDiscovery(); });
        addSpace(page,dp(22));

        sectionHeading(page,"Secure pairing","Approve your Windows PC before sharing anything.");
        LinearLayout pairing=card(page);
        pairView=text("Not paired yet",13,MUTED,false);
        pairing.addView(pairView);
        pairButton=actionButton("Pair with Windows PC",true);
        LinearLayout.LayoutParams pairParams=new LinearLayout.LayoutParams(-1,dp(48));
        pairParams.topMargin=dp(12);
        pairing.addView(pairButton,pairParams);
        pairButton.setOnClickListener(v -> {
            if(identity==null) { pairView.setText("Device identity could not be initialized"); return; }
            pairButton.setEnabled(false);
            SavLinkPairing.listen(this,identity,(name,id,fp,result) -> new AlertDialog.Builder(this)
                .setTitle("Trust this computer?")
                .setMessage(name+"\nDevice ID: "+id+"\n\nSHA-256 fingerprint:\n"+fp+
                    "\n\nOnly approve if this is your own Windows PC.")
                .setPositiveButton("Trust PC",(dialog,which)->result.accept(true))
                .setNegativeButton("Reject",(dialog,which)->result.accept(false))
                .setOnCancelListener(dialog->result.accept(false)).show(),
                message -> runOnUiThread(()->{
                    pairView.setText(message);
                    if(message.startsWith("Pairing completed")||message.startsWith("Pairing stopped")) pairButton.setEnabled(true);
                }));
        });
        addSpace(page,dp(22));

        sectionHeading(page,"Phone sharing","Keep the service running while your PC accesses files.");
        LinearLayout sharing=card(page);
        shareView=text("Share server stopped",13,MUTED,false);
        sharing.addView(shareView);
        shareButton=actionButton("Start sharing",true);
        LinearLayout.LayoutParams shareParams=new LinearLayout.LayoutParams(-1,dp(50));
        shareParams.topMargin=dp(12);
        sharing.addView(shareButton,shareParams);
        shareButton.setOnClickListener(v -> { if(shareRequested) stopShareServer(); else startShareServer(); });
        Button copyError=actionButton("Copy diagnostic status",false);
        LinearLayout.LayoutParams copyParams=new LinearLayout.LayoutParams(-1,dp(44));
        copyParams.topMargin=dp(8);
        sharing.addView(copyError,copyParams);
        copyError.setOnClickListener(v -> {
            String diagnostic=shareView.getText().toString();
            ClipboardManager clipboard=(ClipboardManager)getSystemService(CLIPBOARD_SERVICE);
            clipboard.setPrimaryClip(ClipData.newPlainText("SavLink share diagnostic",diagnostic));
            Toast.makeText(this,"Status copied. Paste it into the chat.",Toast.LENGTH_SHORT).show();
        });

        addSpace(page,dp(24));
        TextView footer=text("PRIVATE BY DESIGN  •  LOCAL NETWORK ONLY\nFolder access is granted by you. New computers must be approved.",11,MUTED,false);
        footer.setGravity(Gravity.CENTER);
        page.addView(footer);
        setContentView(scroll);

        IntentFilter shareFilter=new IntentFilter(SavLinkShareService.ACTION_STATUS);
        if(Build.VERSION.SDK_INT>=33) registerReceiver(shareStatusReceiver,shareFilter,Context.RECEIVER_NOT_EXPORTED);
        else registerReceiver(shareStatusReceiver,shareFilter);
        loadSavedFolders(prefs);
        refreshFolderView();
        shareRequested=prefs.getBoolean("sharing_enabled",false);
        if(shareRequested) {
            shareButton.setText("Stop sharing");
            shareView.setText("Background sharing service enabled");
            heroStatus.setText("Restoring phone sharing…");
            Intent service=new Intent(this,SavLinkShareService.class).setAction(SavLinkShareService.ACTION_START);
            if(Build.VERSION.SDK_INT>=26) startForegroundService(service); else startService(service);
            startDiscovery();
        } else if(autoShareSwitch.isChecked()) {
            waitForShareBeforeDiscovery=true;
            startShareServer();
        } else startDiscovery();
    }

    private int dp(int value) { return Math.round(value*getResources().getDisplayMetrics().density); }
    private GradientDrawable round(int color,int radius) {
        GradientDrawable d=new GradientDrawable(); d.setColor(color); d.setCornerRadius(radius); return d;
    }
    private TextView text(String value,int size,int color,boolean bold) {
        TextView t=new TextView(this); t.setText(value); t.setTextSize(size); t.setTextColor(color);
        t.setTypeface(Typeface.create("sans-serif",bold?Typeface.BOLD:Typeface.NORMAL));
        t.setLineSpacing(dp(2),1f); return t;
    }
    private LinearLayout card(LinearLayout parent) {
        LinearLayout box=new LinearLayout(this); box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(17),dp(16),dp(17),dp(16));
        box.setBackground(round(PANEL,dp(18)));
        parent.addView(box,new LinearLayout.LayoutParams(-1,-2)); return box;
    }
    private LinearLayout horizontal() {
        LinearLayout row=new LinearLayout(this); row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL); return row;
    }
    private void sectionHeading(LinearLayout parent,String title,String subtitle) {
        parent.addView(text(title,18,TEXT,true));
        TextView sub=text(subtitle,12,MUTED,false);
        LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(-1,-2);
        p.topMargin=dp(3); p.bottomMargin=dp(10); parent.addView(sub,p);
    }
    private void addSpace(LinearLayout parent,int height) {
        View v=new View(this); parent.addView(v,new LinearLayout.LayoutParams(1,height));
    }
    private Button actionButton(String label,boolean primary) {
        Button b=new Button(this); b.setText(label); b.setAllCaps(false); b.setTextSize(14);
        b.setTypeface(Typeface.create("sans-serif-medium",Typeface.BOLD));
        b.setTextColor(primary?0xff071321:TEXT);
        b.setBackground(round(primary?BLUE:PANEL2,dp(13)));
        b.setPadding(dp(12),0,dp(12),0);
        if(Build.VERSION.SDK_INT>=21) b.setStateListAnimator(null);
        return b;
    }

    @Override protected void onActivityResult(int requestCode,int resultCode,Intent data) {
        super.onActivityResult(requestCode,resultCode,data);
        if(requestCode!=PICK_FOLDER||resultCode!=RESULT_OK||data==null)return;
        Uri uri=data.getData();
        int flags=data.getFlags()&(Intent.FLAG_GRANT_READ_URI_PERMISSION|Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
        try {
            getContentResolver().takePersistableUriPermission(uri,flags);
            boolean exists=false;
            for(Uri existing:selectedTrees) if(existing.equals(uri)) { exists=true; break; }
            if(!exists) selectedTrees.add(uri);
            saveFolders();
            if(shareRequested) updateShareServiceFolders();
            refreshFolderView();
            if(autoShareSwitch!=null && autoShareSwitch.isChecked()) startShareServer();
        } catch(SecurityException e) { folderView.setText("Folder permission error: "+e.getMessage()); }
    }

    private void loadSavedFolders(SharedPreferences prefs) {
        selectedTrees.clear();
        String json=prefs.getString("folder_uris",null);
        try {
            if(json!=null) {
                JSONArray array=new JSONArray(json);
                for(int i=0;i<array.length();i++) selectedTrees.add(Uri.parse(array.getString(i)));
            } else {
                String legacy=prefs.getString("folder_uri",null);
                if(legacy!=null) selectedTrees.add(Uri.parse(legacy));
            }
        } catch(Exception e) { folderView.setText("Saved folder list could not be read: "+e.getMessage()); }
    }

    private void saveFolders() {
        JSONArray array=new JSONArray();
        for(Uri uri:selectedTrees) array.put(uri.toString());
        getSharedPreferences("savlink",MODE_PRIVATE).edit().putString("folder_uris",array.toString()).apply();
    }

    private void refreshFolderView() {
        if(selectedTrees.isEmpty()) { folderView.setText("No folders selected yet"); return; }
        StringBuilder value=new StringBuilder("SHARED ROOTS  ·  "+selectedTrees.size()+"\n");
        for(int i=0;i<selectedTrees.size();i++)
            value.append("  ").append(i+1).append("   ").append(selectedTrees.get(i).getLastPathSegment()).append("\n");
        folderView.setText(value.toString());
        folderView.setTextColor(TEXT);
    }

    private void manageFolders() {
        if(selectedTrees.isEmpty()) { Toast.makeText(this,"No folders to manage",Toast.LENGTH_SHORT).show(); return; }
        String[] labels=new String[selectedTrees.size()];
        for(int i=0;i<selectedTrees.size();i++) labels[i]=(i+1)+". "+selectedTrees.get(i).getLastPathSegment();
        new AlertDialog.Builder(this).setTitle("Remove a shared folder")
            .setItems(labels,(dialog,which)->{
                selectedTrees.remove(which);
                saveFolders();
                if(shareRequested) updateShareServiceFolders();
                refreshFolderView();
                if(selectedTrees.isEmpty()) stopShareServer();
            }).setNegativeButton("Close",null).show();
    }

    private void startDiscovery() {
        if(running)return;
        running=true; discoverButton.setText("Stop discovery"); statusView.setText("Searching local network…");
        WifiManager wifi=(WifiManager)getApplicationContext().getSystemService(WIFI_SERVICE);
        lock=wifi.createMulticastLock("savlink-discovery"); lock.setReferenceCounted(false); lock.acquire();
        new Thread(this::discoveryLoop,"SavLink-Discovery").start();
    }
    private void stopDiscovery() {
        running=false; if(socket!=null)socket.close();
        if(lock!=null&&lock.isHeld())lock.release();
        if(discoverButton!=null)discoverButton.setText("Start discovery");
        if(statusView!=null)statusView.setText("Discovery paused");
    }
    private void discoveryLoop() {
        try {
            InetAddress group=InetAddress.getByName(GROUP);
            socket=new MulticastSocket(null); socket.setReuseAddress(true);
            socket.bind(new InetSocketAddress(PORT));
            NetworkInterface nic=chooseInterface(); if(nic!=null)socket.setNetworkInterface(nic);
            socket.joinGroup(new InetSocketAddress(group,PORT),nic);
            byte[] receive=new byte[512];
            runOnUiThread(()->statusView.setText("Listening for SavLink devices"));
            while(running&&!socket.isClosed()) {
                try {
                    DatagramPacket packet=new DatagramPacket(receive,receive.length);
                    socket.setSoTimeout(300); socket.receive(packet);
                    String msg=new String(packet.getData(),packet.getOffset(),packet.getLength(),StandardCharsets.UTF_8);
                    String[] parts=msg.split("\\|",-1);
                    if(parts.length==4&&"SAVLINK/1".equals(parts[0])&&parts[1].length()==32&&!parts[1].equals(deviceId)) {
                        String endpoint=packet.getAddress().getHostAddress()+":"+parts[3];
                        synchronized(peers){peers.put(parts[1],parts[2]+" — "+endpoint);}
                        StringBuilder out=new StringBuilder();
                        synchronized(peers){for(String peer:peers.values())out.append("•  ").append(peer).append("\n");}
                        String value=out.toString(); runOnUiThread(()->peersView.setText(value));
                    }
                } catch(SocketTimeoutException ignored) {}
            }
        } catch(Exception e) { if(running)runOnUiThread(()->statusView.setText("Discovery error: "+e.getMessage())); }
        finally {
            if(socket!=null){socket.close();socket=null;}
            if(lock!=null&&lock.isHeld())lock.release();
            running=false;
            runOnUiThread(()->discoverButton.setText("Start discovery"));
        }
    }
    private NetworkInterface chooseInterface() {
        try {
            Enumeration<NetworkInterface> all=NetworkInterface.getNetworkInterfaces();
            while(all.hasMoreElements()) {
                NetworkInterface n=all.nextElement();
                if(n.isUp()&&!n.isLoopback()&&n.supportsMulticast())return n;
            }
        } catch(Exception ignored) {}
        return null;
    }
    private void startShareServer() {
        if(selectedTrees.isEmpty()) { shareView.setText("Add at least one folder before sharing"); beginDiscoveryWhenReady(); return; }
        if(identity==null) { shareView.setText("Device identity unavailable"); beginDiscoveryWhenReady(); return; }
        if(shareRequested) return;
        shareRequested=true;
        getSharedPreferences("savlink",MODE_PRIVATE).edit().putBoolean("sharing_enabled",true).apply();
        shareButton.setText("Stop sharing");
        shareView.setText("Starting secure sharing service…");
        heroStatus.setText("Starting phone sharing…");
        Intent service=new Intent(this,SavLinkShareService.class).setAction(SavLinkShareService.ACTION_START);
        if(Build.VERSION.SDK_INT>=26) startForegroundService(service); else startService(service);
    }

    private void updateShareServiceFolders() {
        Intent update=new Intent(this,SavLinkShareService.class).setAction(SavLinkShareService.ACTION_UPDATE);
        startService(update);
    }

    private void beginDiscoveryWhenReady() {
        if(waitForShareBeforeDiscovery) {
            waitForShareBeforeDiscovery=false;
            startDiscovery();
        }
    }

    private void stopShareServer() {
        shareRequested=false;
        getSharedPreferences("savlink",MODE_PRIVATE).edit().putBoolean("sharing_enabled",false).apply();
        stopService(new Intent(this,SavLinkShareService.class));
        if(shareButton!=null) shareButton.setText("Start sharing");
        if(shareView!=null) shareView.setText("Stopping background sharing service…");
        if(heroStatus!=null) heroStatus.setText("Sharing stopped");
    }

    @Override protected void onDestroy() {
        stopDiscovery();
        try { unregisterReceiver(shareStatusReceiver); } catch(IllegalArgumentException ignored) {}
        super.onDestroy();
    }
}
