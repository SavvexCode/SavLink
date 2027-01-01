package mw.savlink.android;

import android.app.Activity;
import android.animation.ValueAnimator;
import android.app.AlertDialog;
import android.app.ProgressDialog;
import android.content.*;
import android.content.res.ColorStateList;
import android.graphics.*;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.view.SurfaceView;
import android.view.animation.AlphaAnimation;
import android.view.animation.Animation;
import android.widget.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import org.json.JSONArray;

public final class MainActivity extends Activity {
    private static final int PICK_FOLDER=41;
    private static final String GROUP="239.255.42.99";
    private static final int PORT=45821;
    private static final int BG=0xff0B1019, PANEL=0xff141E2C, PANEL2=0xff1B293B;
    private static final int TEXT=0xffE9EEF7, MUTED=0xff93A4BC, BLUE=0xff397FE8;
    private static final int GREEN=0xff66C6A8, BORDER=0xff223047;

    private final Map<String,PeerInfo> peers=new LinkedHashMap<>();
    private LinearLayout deviceGroups;
    private final Set<String> renderedPeerIds=new HashSet<>();
    private final android.os.Handler deviceUiHandler=new android.os.Handler(android.os.Looper.getMainLooper());
    private final Runnable deviceRefresh=new Runnable(){@Override public void run(){refreshDeviceGroups();if(running)deviceUiHandler.postDelayed(this,1800);}};
    private final List<Uri> selectedTrees=new ArrayList<>();
    private LinearLayout pageContent, bottomNav;
    private View discoveryIndicator;
    private SignalPulseView pairingIndicator;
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
    private boolean pairingActive;
    private String lastDeviceState="";
    private RemotePcClient saveClient;
    private String savePath;
    private long saveSize;
    private static final int SAVE_FILE=42;
    private String currentTab="Devices";
    private static final String PREF_AUTO_DISCOVERY="auto_discovery";

    private final BroadcastReceiver shareStatusReceiver = new BroadcastReceiver() {
        @Override public void onReceive(Context context, Intent intent) {
            String message=intent.getStringExtra(SavLinkShareService.EXTRA_STATUS);
            if(message==null)return;
            if(shareView!=null)shareView.setText(message);
            if(heroStatus!=null) heroStatus.setText(message.startsWith("Phone share server listening") ? "Your phone is sharing" : message);
            if(message.startsWith("Phone share server listening") && shareButton!=null){shareButton.setText("Sharing active");setToggleStyle(shareButton,true);}
            if(message.startsWith("Phone share server listening on port")) beginDiscoveryWhenReady();
            if(message.startsWith("Share server stopped") || message.startsWith("Sharing failed") ||
               message.startsWith("Sharing not started")) {
                shareRequested=false;
                if(shareButton!=null){shareButton.setText("Start sharing");setToggleStyle(shareButton,false);}
            }
        }
    };

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().setStatusBarColor(BG);
        getWindow().setNavigationBarColor(0xff0E1521);
        getWindow().getDecorView().setSystemUiVisibility(0);
        SharedPreferences prefs=getSharedPreferences("savlink",MODE_PRIVATE);
        try { identity=new AndroidIdentity(this); deviceId=identity.id(); }
        catch(Exception e) { deviceId=prefs.getString("device_id","Unavailable"); }

        LinearLayout root=new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(BG);
        pageContent=new LinearLayout(this);
        pageContent.setOrientation(LinearLayout.VERTICAL);
        pageContent.setPadding(dp(20),dp(16),dp(20),dp(24));
        ScrollView scroll=new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setClipToPadding(false);
        scroll.addView(pageContent);
        root.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));
        bottomNav=new LinearLayout(this);
        bottomNav.setOrientation(LinearLayout.HORIZONTAL);
        bottomNav.setGravity(Gravity.CENTER);
        bottomNav.setPadding(dp(10),dp(7),dp(10),dp(7));
        bottomNav.setBackgroundColor(0xff0E1521);
        root.addView(bottomNav,new LinearLayout.LayoutParams(-1,dp(66)));
        setContentView(root);

        IntentFilter shareFilter=new IntentFilter(SavLinkShareService.ACTION_STATUS);
        if(Build.VERSION.SDK_INT>=33) registerReceiver(shareStatusReceiver,shareFilter,Context.RECEIVER_NOT_EXPORTED);
        else registerReceiver(shareStatusReceiver,shareFilter);

        if(Build.VERSION.SDK_INT>=33&&checkSelfPermission("android.permission.POST_NOTIFICATIONS")!=android.content.pm.PackageManager.PERMISSION_GRANTED)
            requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"},7);
        loadSavedFolders(prefs);
        shareRequested=prefs.getBoolean("sharing_enabled",false);
        renderTab("Devices");
        if(shareRequested) {
            Intent service=new Intent(this,SavLinkShareService.class).setAction(SavLinkShareService.ACTION_START);
            if(Build.VERSION.SDK_INT>=26) startForegroundService(service); else startService(service);
            if(prefs.getBoolean(PREF_AUTO_DISCOVERY,true)) startDiscovery();
        } else if(prefs.getBoolean("auto_share",false) && !selectedTrees.isEmpty()) {
            waitForShareBeforeDiscovery=true;
            startShareServer();
        } else if(prefs.getBoolean(PREF_AUTO_DISCOVERY,true)) startDiscovery();
    }

    private void renderTab(String tab) {
        currentTab=tab;
        pageContent.animate().cancel();
        pageContent.setAlpha(0f);
        pageContent.setTranslationY(dp(7));
        pageContent.removeAllViews();
        bottomNav.removeAllViews();
        addHeader(pageContent);
        switch(tab) {
            case "Storage": buildStoragePage(pageContent); break;
            case "Transfers": buildTransfersPage(pageContent); break;
            case "Settings": buildSettingsPage(pageContent); break;
            case "About": buildAboutPage(pageContent); break;
            default: buildDevicesPage(pageContent); break;
        }
        addBottomItem("Devices","⌂",tab.equals("Devices"));
        addBottomItem("Storage","▤",tab.equals("Storage"));
        addBottomItem("Transfers","⇄",tab.equals("Transfers"));
        addBottomItem("Settings","⚙",tab.equals("Settings")||tab.equals("About"));
        pageContent.animate().alpha(1f).translationY(0f).setDuration(190).start();
    }

    private void addHeader(LinearLayout parent) {
        LinearLayout header=row();
        BrandMark mark=new BrandMark(this);
        header.addView(mark,new LinearLayout.LayoutParams(dp(42),dp(42)));
        LinearLayout words=column();
        words.setPadding(dp(10),0,0,0);
        words.addView(label("SavLink",19,TEXT,true));
        words.addView(label("YOUR STORAGE. YOUR NETWORK.",9,MUTED,true));
        header.addView(words,new LinearLayout.LayoutParams(0,-2,1));
        TextView version=label("0.6.1",10,MUTED,true);
        header.addView(version);
        parent.addView(header);
        space(parent,dp(30));
    }

    private void buildDevicesPage(LinearLayout page) {
        page.addView(label("Devices",30,TEXT,true));
        space(page,dp(5));
        page.addView(label("Your devices, connected.",14,MUTED,false));
        space(page,dp(27));

        // Keep the home screen focused on nearby devices; the app identity is already in the header.
        space(page,dp(18));

        LinearLayout nearbyHead=row();
        nearbyHead.addView(label("Nearby devices",20,TEXT,true),new LinearLayout.LayoutParams(0,-2,1));
        SignalPulseView signal=new SignalPulseView(this);
        signal.setActive(running);
        nearbyHead.addView(signal,new LinearLayout.LayoutParams(dp(34),dp(28)));
        discoveryIndicator=signal;
        page.addView(nearbyHead);
        space(page,dp(5));
        page.addView(label("Devices available on your local network.",12,MUTED,false));
        space(page,dp(13));
        deviceGroups=column();
        page.addView(deviceGroups);
        refreshDeviceGroups();
        if(running) animateDiscoveryIndicator();
        statusView=label(running?"Searching your local network…":"Discovery is paused",11,MUTED,false);
        LinearLayout.LayoutParams statusp=new LinearLayout.LayoutParams(-1,-2);
        statusp.topMargin=dp(10);
        page.addView(statusView,statusp);
        discoverButton=button(running?"Discovery active":"Start discovery",running);
        LinearLayout.LayoutParams dbp=new LinearLayout.LayoutParams(dp(178),dp(42));
        dbp.topMargin=dp(14);
        page.addView(discoverButton,dbp);
        discoverButton.setOnClickListener(v->{if(running)stopDiscovery();else startDiscovery();});
        space(page,dp(20));
        separator(page);
        space(page,dp(20));

        LinearLayout pairingHead=row();
        pairingHead.addView(label("Secure pairing",20,TEXT,true),new LinearLayout.LayoutParams(0,-2,1));
        pairingIndicator=new SignalPulseView(this);
        pairingHead.addView(pairingIndicator,new LinearLayout.LayoutParams(dp(34),dp(28)));
        page.addView(pairingHead);
        space(page,dp(5));
        page.addView(label("Approve another device before it can access shared folders.",12,MUTED,false));
        pairView=label("No pairing request is currently active.",13,MUTED,false);
        LinearLayout.LayoutParams pairp=new LinearLayout.LayoutParams(-1,-2);
        pairp.topMargin=dp(13);
        page.addView(pairView,pairp);
        pairButton=button("Listen for pairing request",false);
        LinearLayout.LayoutParams pbp=new LinearLayout.LayoutParams(dp(218),dp(42));
        pbp.topMargin=dp(10);
        page.addView(pairButton,pbp);
        pairButton.setOnClickListener(v->startPairing());
        if(pairingActive){pairButton.setEnabled(false);pairButton.setText("Listening for pairing");setToggleStyle(pairButton,true);pairView.setText("Waiting for your PC to connect");}
        space(page,dp(22));
        TextView note=label("Your network. Your devices. Your choice.",11,MUTED,false);
        note.setGravity(Gravity.CENTER);
        page.addView(note);
    }

    private void buildStoragePage(LinearLayout page) {
        page.addView(label("Storage",30,TEXT,true));
        space(page,dp(5));
        page.addView(label("Choose what this phone makes available to trusted devices.",14,MUTED,false));
        space(page,dp(27));
        LinearLayout heading=row();
        heading.addView(label("Shared folders",20,TEXT,true),new LinearLayout.LayoutParams(0,-2,1));
        heading.addView(label(selectedTrees.size()+" selected",11,BLUE,true));
        page.addView(heading);
        space(page,dp(6));
        page.addView(label("Only folders you select can be accessed through SavLink.",12,MUTED,false));
        space(page,dp(17));
        folderView=label(folderSummary(),14,TEXT,false);
        folderView.setPadding(dp(2),dp(4),dp(2),dp(4));
        page.addView(folderView);
        space(page,dp(17));
        separator(page);
        space(page,dp(15));
        Button add=button("＋  Add folder",true);
        page.addView(add,new LinearLayout.LayoutParams(dp(154),dp(42)));
        add.setOnClickListener(v->pickFolder());
        Button manage=button("Manage selected folders",false);
        LinearLayout.LayoutParams mp=new LinearLayout.LayoutParams(dp(202),dp(40));
        mp.topMargin=dp(9);
        page.addView(manage,mp);
        manage.setOnClickListener(v->manageFolders());
        space(page,dp(27));
        page.addView(label("PHONE SHARING",10,BLUE,true));
        space(page,dp(8));
        shareView=label(shareRequested?"Sharing service is running or starting.":"Sharing is currently stopped.",13,MUTED,false);
        page.addView(shareView);
        shareButton=button(shareRequested?"Sharing active":"Start sharing",shareRequested);
        LinearLayout.LayoutParams sbp=new LinearLayout.LayoutParams(dp(158),dp(42));
        sbp.topMargin=dp(12);
        page.addView(shareButton,sbp);
        shareButton.setOnClickListener(v->{if(shareRequested)stopShareServer();else startShareServer();});
        android.widget.Switch writeSwitch=new android.widget.Switch(this);
        writeSwitch.setText("Allow paired devices to change files");
        writeSwitch.setTextColor(TEXT);
        writeSwitch.setChecked(getSharedPreferences("savlink",MODE_PRIVATE).getBoolean("allow_write",false));
        writeSwitch.setOnCheckedChangeListener((v,on)->getSharedPreferences("savlink",MODE_PRIVATE).edit().putBoolean("allow_write",on).apply());
        page.addView(writeSwitch);
        if(Build.VERSION.SDK_INT>=30) {
            Switch full=new Switch(this);
            full.setText("Share all phone storage (like an SD card)");
            full.setTextColor(TEXT);
            full.setChecked(FullStorage.enabled(this));
            full.setOnCheckedChangeListener((v,on)->{
                getSharedPreferences("savlink",MODE_PRIVATE).edit().putBoolean("full_storage",on).apply();
                if(on&&!android.os.Environment.isExternalStorageManager())
                    startActivity(new Intent(android.provider.Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,Uri.parse("package:"+getPackageName())));
            });
            page.addView(full);
        }
        space(page,dp(17));
        page.addView(label("Folder permissions are managed by Android. Removing a folder here does not delete its contents.",11,MUTED,false));
    }

    private void buildTransfersPage(LinearLayout page) {
        page.addView(label("Transfers",30,TEXT,true));
        space(page,dp(5));
        page.addView(label("File activity across your connected devices.",14,MUTED,false));
        space(page,dp(35));
        TextView glyph=label("⇄",42,BLUE,true);
        glyph.setGravity(Gravity.CENTER);
        page.addView(glyph,new LinearLayout.LayoutParams(-1,dp(65)));
        space(page,dp(14));
        TextView title=label("Transfer history",19,TEXT,true);
        title.setGravity(Gravity.CENTER);
        page.addView(title);
        space(page,dp(7));
        TextView desc=label("A live transfer queue will appear here when transfer tracking is integrated into the Android app.",13,MUTED,false);
        desc.setGravity(Gravity.CENTER);
        page.addView(desc);
        space(page,dp(28));
        separator(page);
        space(page,dp(16));
        page.addView(label("Planned for this space",12,BLUE,true));
        space(page,dp(8));
        page.addView(label("Active transfers and progress\nCompleted and failed transfers\nFile sizes and transfer speeds\nCancellation controls where supported",13,MUTED,false));
    }

    private void buildAboutPage(LinearLayout page) {
        page.addView(label("About SavLink",30,TEXT,true));
        space(page,dp(6));
        page.addView(label("Your storage. Your network.",14,MUTED,false));
        space(page,dp(30));
        LinearLayout brand=row();
        brand.addView(new BrandMark(this),new LinearLayout.LayoutParams(dp(54),dp(54)));
        LinearLayout name=column();
        name.setPadding(dp(14),0,0,0);
        name.addView(label("SavLink",23,TEXT,true));
        name.addView(label("A SAVVEX CODE PRODUCT",10,BLUE,true));
        brand.addView(name);
        page.addView(brand);
        space(page,dp(28));
        page.addView(label("What is SavLink?",19,TEXT,true));
        space(page,dp(8));
        page.addView(label("SavLink is a local-network file access project designed to connect computers and Android phones, making selected folders available across your own devices.",14,MUTED,false));
        space(page,dp(20));
        separator(page);
        space(page,dp(20));
        page.addView(label("How it works",19,TEXT,true));
        space(page,dp(8));
        page.addView(label("Devices discover one another on the local network. You approve trusted peers, choose which folders to share, and use a secure connection to access shared files. The project is being developed for PC-to-PC, phone-to-PC and phone-to-phone workflows; support depends on platform integration and testing in each build. SavLink is designed around device-to-device communication rather than requiring a cloud storage account.",14,MUTED,false));
        space(page,dp(20));
        separator(page);
        space(page,dp(20));
        page.addView(label("Privacy by design",19,TEXT,true));
        space(page,dp(8));
        page.addView(label("You choose the folders that are shared and the devices you trust. Local-network access is the focus; sharing should never mean opening your entire device to everyone on the network.",14,MUTED,false));
        space(page,dp(24));
        page.addView(label("Savvex Code",19,TEXT,true));
        space(page,dp(6));
        page.addView(label("SavLink is part of the Savvex Code family of independent software products. Explore the projects, follow development and contribute through GitHub.",13,MUTED,false));
        Button profile=button("Explore Savvex Code on GitHub  ↗",true);
        LinearLayout.LayoutParams gp=new LinearLayout.LayoutParams(-1,dp(49));
        gp.topMargin=dp(14);
        page.addView(profile,gp);
        profile.setOnClickListener(v->openUrl("https://github.com/SavvexCode"));
        Button repo=button("View the SavLink repository",false);
        LinearLayout.LayoutParams rp=new LinearLayout.LayoutParams(-1,dp(47));
        rp.topMargin=dp(9);
        page.addView(repo,rp);
        repo.setOnClickListener(v->openUrl("https://github.com/SavvexCode/SavLink"));
        space(page,dp(24));
        TextView meta=label("SAVLINK FOR ANDROID  ·  VERSION 0.6.1",10,MUTED,true);
        meta.setGravity(Gravity.CENTER);
        page.addView(meta);
    }

    private void buildSettingsPage(LinearLayout page) {
        page.addView(label("Settings",30,TEXT,true));
        space(page,dp(5));
        page.addView(label("Configure how SavLink behaves on this phone.",14,MUTED,false));
        space(page,dp(30));

        page.addView(label("STARTUP",10,BLUE,true));
        space(page,dp(8));
        addSetting(page,"Auto-start sharing","Start the phone sharing service when SavLink opens.",getSharedPreferences("savlink",MODE_PRIVATE).getBoolean("auto_share",false),enabled->{
            getSharedPreferences("savlink",MODE_PRIVATE).edit().putBoolean("auto_share",enabled).apply();
            if(enabled)startShareServer();else stopShareServer();
        });
        separator(page);
        addSetting(page,"Discover devices on launch","Search for SavLink peers when the app opens.",getSharedPreferences("savlink",MODE_PRIVATE).getBoolean(PREF_AUTO_DISCOVERY,true),enabled->{
            getSharedPreferences("savlink",MODE_PRIVATE).edit().putBoolean(PREF_AUTO_DISCOVERY,enabled).apply();
            if(enabled&&!running)startDiscovery();
            else if(!enabled&&running)stopDiscovery();
        });
        space(page,dp(25));
        page.addView(label("NETWORK & SECURITY",10,BLUE,true));
        space(page,dp(9));
        page.addView(label("SavLink uses your local network to discover nearby peers. Secure pairing asks you to approve a device before it is trusted. Keep discovery enabled while you want nearby devices to appear.",13,MUTED,false));
        space(page,dp(24));
        separator(page);
        space(page,dp(20));
        page.addView(label("APP INFORMATION",10,BLUE,true));
        space(page,dp(9));
        page.addView(label("Version     0.6.1\nPlatform    Android\nDevice ID   "+shortId(deviceId),12,MUTED,false));
        space(page,dp(22));
        separator(page);
        TextView about=label("About SavLink     ›",15,TEXT,true);
        about.setPadding(0,dp(17),0,dp(17));
        page.addView(about);
        about.setOnClickListener(v->renderTab("About"));
    }

    private interface SettingChanged { void changed(boolean enabled); }
    private void addSetting(LinearLayout page,String title,String description,boolean checked,SettingChanged callback) {
        LinearLayout line=row();
        LinearLayout copy=column();
        copy.addView(label(title,15,TEXT,true));
        TextView desc=label(description,11,MUTED,false);
        LinearLayout.LayoutParams dp=new LinearLayout.LayoutParams(-1,-2);
        dp.topMargin=dp(4);
        copy.addView(desc,dp);
        line.addView(copy,new LinearLayout.LayoutParams(0,-2,1));
        Switch toggle=new Switch(this);
        toggle.setButtonTintList(ColorStateList.valueOf(BLUE));
        toggle.setChecked(checked);
        line.addView(toggle);
        page.addView(line);
        toggle.setOnCheckedChangeListener((button,enabled)->callback.changed(enabled));
        space(page,dp(16));
    }

    private void separator(LinearLayout parent) {
        View line=new View(this);
        line.setBackgroundColor(BORDER);
        parent.addView(line,new LinearLayout.LayoutParams(-1,dp(1)));
    }

    private void animateDiscoveryIndicator() {
        if(discoveryIndicator instanceof SignalPulseView)
            ((SignalPulseView)discoveryIndicator).setActive(true);
    }

    private void refreshDeviceGroups() {
        if(deviceGroups==null)return;
        Map<String,?> trusted=getSharedPreferences("savlink_trust",MODE_PRIVATE).getAll();
        Set<String> trustedIds=new HashSet<>();
        for(String key:trusted.keySet())
            if(!key.endsWith("_fp")&&!key.endsWith("_name"))trustedIds.add(key);

        long now=System.currentTimeMillis();
        List<PeerInfo> nearby=new ArrayList<>();
        synchronized(peers) {
            Iterator<Map.Entry<String,PeerInfo>> it=peers.entrySet().iterator();
            while(it.hasNext()) {
                PeerInfo peer=it.next().getValue();
                if(now-peer.lastSeen>8000)continue;
                if(!trustedIds.contains(peer.id))nearby.add(peer);
            }
        }

        StringBuilder state=new StringBuilder(new TreeMap<String,Object>(trusted).toString());
        for(PeerInfo peer:nearby)state.append(peer.id).append(peer.endpoint).append(peer.name);
        synchronized(peers){for(String id:new TreeSet<>(trustedIds)){PeerInfo s=peers.get(id);state.append(s!=null&&now-s.lastSeen<8000?s.endpoint:"-");}}
        if(deviceGroups.getChildCount()>0&&state.toString().equals(lastDeviceState))return;
        lastDeviceState=state.toString();
        deviceGroups.removeAllViews();
        addDeviceSection(deviceGroups,"TRUSTED DEVICES",
            trustedIds.isEmpty()?"Devices you have approved will appear here.":"Your approved devices.");
        if(trustedIds.isEmpty()) addEmptyDeviceLine(deviceGroups,"No trusted devices yet.");
        else {
            List<String> ids=new ArrayList<>(trustedIds);
            Collections.sort(ids);
            for(String id:ids) {
                String name=(String)trusted.get(id+"_name");
                if(name==null||name.trim().isEmpty())name="SavLink device";
                PeerInfo seen;
                synchronized(peers){seen=peers.get(id);}
                boolean online=seen!=null&&now-seen.lastSeen<8000;
                addDeviceRow(deviceGroups,id,name,online,
                    online?"Online · "+seen.endpoint:"Offline",true);
            }
        }

        space(deviceGroups,dp(22));
        addDeviceSection(deviceGroups,"NEARBY DEVICES",
            "Devices detected on this local network that are not trusted yet.");
        if(nearby.isEmpty()) addEmptyDeviceLine(deviceGroups,"No new devices found. Keep discovery active.");
        else for(PeerInfo peer:nearby)
            addDeviceRow(deviceGroups,peer.id,peer.name,true,"New device · "+peer.endpoint,false);
    }

    private void addDeviceSection(LinearLayout parent,String heading,String subtitle) {
        parent.addView(label(heading,10,BLUE,true));
        TextView sub=label(subtitle,11,MUTED,false);
        LinearLayout.LayoutParams sp=new LinearLayout.LayoutParams(-1,-2);
        sp.topMargin=dp(5); sp.bottomMargin=dp(10);
        parent.addView(sub,sp);
    }

    private void addEmptyDeviceLine(LinearLayout parent,String message) {
        TextView empty=label(message,13,MUTED,false);
        empty.setPadding(0,dp(5),0,dp(8));
        parent.addView(empty);
    }

    private void addDeviceRow(LinearLayout parent,String id,String name,boolean online,
                              String detail,boolean trusted) {
        LinearLayout row=row();
        row.setPadding(0,dp(11),0,dp(11));
        DeviceDot dot=new DeviceDot(this,online);
        row.addView(dot,new LinearLayout.LayoutParams(dp(13),dp(13)));
        LinearLayout copy=column();
        copy.setPadding(dp(12),0,dp(8),0);
        copy.addView(label(name,15,TEXT,true));
        copy.addView(label(detail,10,online?GREEN:MUTED,false));
        copy.addView(label("ID  "+shortId(id),9,MUTED,false));
        row.addView(copy,new LinearLayout.LayoutParams(0,-2,1));
        TextView state=label(trusted?(online?"TRUSTED":"OFFLINE"):"NEW",9,
            online?GREEN:MUTED,true);
        row.addView(state);
        if(trusted) {
            // Browsing finds the PC again by itself if its address changed.
            Button browse=button("Open",true);
            LinearLayout.LayoutParams bp=new LinearLayout.LayoutParams(dp(76),dp(36));
            bp.leftMargin=dp(8);
            row.addView(browse,bp);
            browse.setOnClickListener(v->startActivity(new Intent(this,BrowserActivity.class).putExtra("id",id).putExtra("name",name)));
        }
        if(trusted) {
            Button forget=button("Forget",false);
            LinearLayout.LayoutParams fp=new LinearLayout.LayoutParams(dp(72),dp(36));
            fp.leftMargin=dp(6);
            row.addView(forget,fp);
            forget.setOnClickListener(v->new AlertDialog.Builder(this).setTitle("Forget "+name+"?")
                .setMessage("It will have to be paired again before it can connect.")
                .setPositiveButton("Forget",(d,w)->{
                    getSharedPreferences("savlink_trust",MODE_PRIVATE).edit().remove(id).remove(id+"_fp").remove(id+"_name").apply();
                    getSharedPreferences("savlink_endpoints",MODE_PRIVATE).edit().remove(id).apply();
                    notifyFilesApp();
                    refreshDeviceGroups();
                }).setNegativeButton("Keep",null).show());
        }
        parent.addView(row);
        if(!trusted && !renderedPeerIds.contains(id)) {
            row.setAlpha(0f); row.setTranslationX(dp(12));
            row.animate().alpha(1f).translationX(0f).setDuration(300).start();
            renderedPeerIds.add(id);
        }
        View line=new View(this);line.setBackgroundColor(BORDER);
        parent.addView(line,new LinearLayout.LayoutParams(-1,dp(1)));
    }

    private void browseRemote(PeerInfo peer) {
        String[] endpoint=peer.endpoint.split(":");
        if(endpoint.length<2){Toast.makeText(this,"Invalid device address",Toast.LENGTH_SHORT).show();return;}
        String host=peer.endpoint.substring(0,peer.endpoint.lastIndexOf(':'));
        int port;
        try{port=Integer.parseInt(endpoint[endpoint.length-1]);}
        catch(Exception e){Toast.makeText(this,"Invalid device port",Toast.LENGTH_SHORT).show();return;}
        ProgressDialog progress=new ProgressDialog(this);
        progress.setMessage("Connecting securely to "+peer.name+"…");
        progress.setCancelable(true);progress.show();
        new Thread(()->{
            try {
                RemotePcClient client=new RemotePcClient(identity,host,port,peer.id);
                runOnUiThread(()->{if(!isFinishing()&&progress.isShowing()){progress.dismiss();showRemoteFolder(peer,client,"");}else client.close();});
            } catch(Exception e) {
                runOnUiThread(()->{progress.dismiss();new AlertDialog.Builder(this).setTitle("Could not connect")
                    .setMessage(e.getMessage()).setPositiveButton("OK",null).show();});
            }
        },"SavLink-Remote-Browse").start();
    }

    private void showRemoteFolder(PeerInfo peer,RemotePcClient client,String path) {
        ProgressDialog progress=new ProgressDialog(this);
        progress.setMessage("Loading "+(path.isEmpty()?"shared folder":path)+"…");
        progress.setCancelable(true);progress.show();
        progress.setOnCancelListener(d->client.close());
        new Thread(()->{
            try {
                List<RemotePcClient.Entry> entries=client.list(path);
                runOnUiThread(()->{
                    if(isFinishing()||!progress.isShowing()){client.close();return;}
                    progress.dismiss();
                    String[] labels=new String[entries.size()];
                    for(int i=0;i<entries.size();i++){
                        RemotePcClient.Entry e=entries.get(i);
                        labels[i]=(e.directory?"▰  ":"▤  ")+e.name+(e.directory?"/":"   ·   "+android.text.format.Formatter.formatFileSize(this,e.size));
                    }
                    AlertDialog dialog=new AlertDialog.Builder(this).setTitle(peer.name+"  /  "+(path.isEmpty()?"Shared folder":path))
                        .setItems(labels,(d,which)->{
                            RemotePcClient.Entry e=entries.get(which);
                            String child=path.isEmpty()?e.name:path+"/"+e.name;
                            if(e.directory)showRemoteFolder(peer,client,child);
                            else playRemoteFile(peer,client,child,path,e.size);
                        }).setNegativeButton(path.isEmpty()?"Close":"Back",(d,w)->{
                            if(path.isEmpty())client.close();
                            else {int slash=path.lastIndexOf('/');showRemoteFolder(peer,client,slash<0?"":path.substring(0,slash));}
                        }).create();
                    dialog.setOnCancelListener(d->{if(path.isEmpty())client.close();else {int slash=path.lastIndexOf('/');showRemoteFolder(peer,client,slash<0?"":path.substring(0,slash));}});
                    dialog.show();
                });
            } catch(Exception e) {
                runOnUiThread(()->{progress.dismiss();new AlertDialog.Builder(this).setTitle("Folder unavailable")
                    .setMessage(e.getMessage()).setPositiveButton("Close",(d,w)->client.close()).show();});
            }
        },"SavLink-Remote-List").start();
    }

    private void playRemoteFile(PeerInfo peer,RemotePcClient client,String path,String parentPath,long size) {
        String lower=path.toLowerCase(Locale.ROOT);
        boolean media=lower.endsWith(".mp4")||lower.endsWith(".mkv")||lower.endsWith(".webm")||
            lower.endsWith(".mp3")||lower.endsWith(".wav")||lower.endsWith(".m4a")||
            lower.endsWith(".aac")||lower.endsWith(".ogg")||lower.endsWith(".flac");
        if(!media) {
            new AlertDialog.Builder(this).setTitle("File selected").setMessage(path+"\n\nPreview is available for common audio and video formats.")
                .setPositiveButton("Back to folder",(d,w)->showRemoteFolder(peer,client,parentPath))
                .setNeutralButton("Save to phone",(d,w)->saveToPhone(client,path,size)).show();return;
        }
        ProgressDialog progress=new ProgressDialog(this);progress.setMessage("Opening media stream…");progress.setCancelable(false);progress.show();
        new Thread(()->{
            long handle=0;
            try {
                handle=client.openRead(path);
                final long h=handle;
                runOnUiThread(()->{
                    SurfaceView surface=new SurfaceView(this);
                    LinearLayout layout=new LinearLayout(this);layout.setOrientation(LinearLayout.VERTICAL);
                    layout.setPadding(dp(12),dp(8),dp(12),dp(8));
                    layout.addView(surface,new LinearLayout.LayoutParams(-1,dp(220)));
                    TextView caption=label(path,12,MUTED,false);caption.setMaxLines(2);layout.addView(caption);
                    AlertDialog dialog=new AlertDialog.Builder(this).setTitle("SavLink · "+peer.name).setView(layout).setNegativeButton("Close",null)
                        .setNeutralButton("Save to phone",(d,w)->saveToPhone(client,path,size)).create();
                    android.media.MediaPlayer player=new android.media.MediaPlayer();
                    final long fileHandle=h;
                    player.setDataSource(new android.media.MediaDataSource(){
                        @Override public int readAt(long position,byte[] buffer,int offset,int length)throws IOException{
                            if(position>=size)return -1;
                            int wanted=(int)Math.min(Math.min((long)length,RemotePcClient.CHUNK),size-position);
                            byte[] bytes=client.read(fileHandle,position,wanted);
                            if(bytes.length==0)return -1;
                            System.arraycopy(bytes,0,buffer,offset,bytes.length);return bytes.length;
                        }
                        @Override public long getSize(){return size;}
                        @Override public void close(){try{client.closeHandle(fileHandle);}catch(Exception ignored){}}
                    });
                    player.setOnPreparedListener(mp->{progress.dismiss();mp.setDisplay(surface.getHolder());mp.start();});
                    player.setOnErrorListener((mp,what,extra)->{progress.dismiss();Toast.makeText(this,"Media playback failed ("+what+"/"+extra+")",Toast.LENGTH_LONG).show();return true;});
                    surface.getHolder().addCallback(new android.view.SurfaceHolder.Callback(){
                        public void surfaceCreated(android.view.SurfaceHolder holder){player.setDisplay(holder);}
                        public void surfaceChanged(android.view.SurfaceHolder holder,int f,int w,int h2){}
                        public void surfaceDestroyed(android.view.SurfaceHolder holder){player.setDisplay(null);}
                    });
                    dialog.setOnDismissListener(d->new Thread(()->{try{player.release();}catch(Exception ignored){} runOnUiThread(()->{if(!isFinishing())showRemoteFolder(peer,client,parentPath);});},"SavLink-Media-Close").start());
                    dialog.show();
                    try{player.prepareAsync();}
                    catch(Exception ex){
                        progress.dismiss();
                        Toast.makeText(this,"Could not start media playback: "+ex.getMessage(),Toast.LENGTH_LONG).show();
                        dialog.dismiss();
                    }
                });
            } catch(Exception e) {
                if(handle!=0)try{client.closeHandle(handle);}catch(Exception ignored){}
                runOnUiThread(()->{progress.dismiss();new AlertDialog.Builder(this).setTitle("Playback unavailable")
                    .setMessage(e.getMessage()).setPositiveButton("Close",null).show();});
            }
        },"SavLink-Media-Open").start();
    }

    private void notifyFilesApp() {
        getContentResolver().notifyChange(android.provider.DocumentsContract.buildRootsUri(SavLinkDocumentsProvider.authority(this)),null);
    }

    private void saveToPhone(RemotePcClient client,String path,long size) {
        saveClient=client; savePath=path; saveSize=size;
        Intent i=new Intent(Intent.ACTION_CREATE_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("application/octet-stream");
        i.putExtra(Intent.EXTRA_TITLE,path.substring(path.lastIndexOf('/')+1));
        startActivityForResult(i,SAVE_FILE);
    }

    // Uses its own connection so closing the browser does not stop the copy.
    private void copyToPhone(Uri target) {
        final String path=savePath; final long size=saveSize; final RemotePcClient client=saveClient;
        if(client==null)return;
        Toast.makeText(this,"Saving\u2026",Toast.LENGTH_SHORT).show();
        new Thread(()->{
            String result="Saved to phone";
            try(OutputStream out=getContentResolver().openOutputStream(target)) {
                long handle=client.openRead(path), at=0;
                while(at<size) {
                    byte[] data=client.read(handle,at,(int)Math.min(RemotePcClient.CHUNK,size-at));
                    if(data.length==0)throw new IOException("The file ended early");
                    out.write(data); at+=data.length;
                }
                client.closeHandle(handle);
            } catch(Exception e) {
                result="Save failed: "+e.getMessage();
                try{android.provider.DocumentsContract.deleteDocument(getContentResolver(),target);}catch(Exception ignored){}
            }
            final String message=result;
            runOnUiThread(()->Toast.makeText(this,message,Toast.LENGTH_LONG).show());
        },"SavLink-Save").start();
    }

    private void addBottomItem(String name,String glyph,boolean selected) {
        LinearLayout item=column();
        item.setGravity(Gravity.CENTER);
        item.setPadding(dp(2),dp(1),dp(2),dp(1));
        TextView symbol=label(glyph,19,selected?BLUE:MUTED,true);
        symbol.setGravity(Gravity.CENTER);
        symbol.setBackground(round(selected?0xff1A3150:0x00000000,dp(16)));
        item.addView(symbol,new LinearLayout.LayoutParams(dp(48),dp(29)));
        TextView caption=label(name,10,selected?BLUE:MUTED,selected);
        caption.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams cp=new LinearLayout.LayoutParams(-1,-2);
        cp.topMargin=dp(3);
        item.addView(caption,cp);
        bottomNav.addView(item,new LinearLayout.LayoutParams(0,-1,1));
        item.setOnClickListener(v->renderTab(name));
    }

    private void startPairing() {
        if(identity==null) { pairView.setText("Device identity could not be initialized"); return; }
        pairingActive=true;
        pairButton.setEnabled(false);
        pairButton.setText("Listening for pairing");
        setToggleStyle(pairButton,true);
        if(pairingIndicator!=null)pairingIndicator.setActive(true);
        SavLinkPairing.listen(this,identity,(name,id,fp,result)->new AlertDialog.Builder(this)
            .setTitle("Does your PC show this code?")
            .setMessage(fp.substring(0,3)+" "+fp.substring(3)+"\n\n"+name+"\n\nApprove only if the codes match.")
            .setPositiveButton("Codes match",(dialog,which)->result.accept(true))
            .setNegativeButton("Reject",(dialog,which)->result.accept(false))
            .setOnCancelListener(dialog->result.accept(false)).show(),
            message->runOnUiThread(()->{
                if(pairView!=null)pairView.setText(message);
                if(message.startsWith("Paired with")||message.startsWith("Pairing stopped")) {
                    pairingActive=false;
                    notifyFilesApp();
                    if(pairButton!=null){pairButton.setEnabled(true);pairButton.setText("Listen for pairing request");setToggleStyle(pairButton,false);}
                    if(pairingIndicator!=null)pairingIndicator.setActive(false);
                    refreshDeviceGroups();
                }
            }));
        pairView.setText("Listening for a secure pairing request…");
    }

    private void pickFolder() {
        Intent i=new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE);
        i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION|Intent.FLAG_GRANT_WRITE_URI_PERMISSION|Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION);
        startActivityForResult(i,PICK_FOLDER);
    }

    private void openUrl(String url) {
        try { startActivity(new Intent(Intent.ACTION_VIEW,Uri.parse(url))); }
        catch(Exception e) { Toast.makeText(this,"Could not open link",Toast.LENGTH_SHORT).show(); }
    }

    private String shortId(String id) {
        if(id==null)return "Unavailable";
        return id.length()>16?id.substring(0,8)+"…"+id.substring(id.length()-6):id;
    }

    private String folderSummary() {
        if(selectedTrees.isEmpty())return "No folders selected yet.";
        StringBuilder b=new StringBuilder();
        for(int i=0;i<selectedTrees.size();i++) {
            if(i>0)b.append("\n");
            b.append("▰  ").append(selectedTrees.get(i).getLastPathSegment());
        }
        return b.toString();
    }

    private int dp(int value) { return Math.round(value*getResources().getDisplayMetrics().density); }
    private GradientDrawable round(int color,int radius) {
        GradientDrawable d=new GradientDrawable(); d.setColor(color); d.setCornerRadius(radius); return d;
    }
    private TextView label(String value,int size,int color,boolean bold) {
        TextView t=new TextView(this); t.setText(value); t.setTextSize(size); t.setTextColor(color);
        t.setTypeface(android.graphics.Typeface.create("sans-serif",bold?android.graphics.Typeface.BOLD:android.graphics.Typeface.NORMAL));
        t.setLineSpacing(dp(2),1f); return t;
    }
    private LinearLayout column() { LinearLayout l=new LinearLayout(this); l.setOrientation(LinearLayout.VERTICAL); return l; }
    private LinearLayout row() { LinearLayout l=new LinearLayout(this); l.setOrientation(LinearLayout.HORIZONTAL); l.setGravity(Gravity.CENTER_VERTICAL); return l; }
    private void section(LinearLayout parent,String title,String subtitle) {
        parent.addView(label(title,17,TEXT,true));
        TextView sub=label(subtitle,12,MUTED,false);
        LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(-1,-2); p.topMargin=dp(4); p.bottomMargin=dp(10); parent.addView(sub,p);
    }
    private void space(LinearLayout parent,int height) { View v=new View(this); parent.addView(v,new LinearLayout.LayoutParams(1,height)); }
    private Button button(String title,boolean primary) {
        Button b=new Button(this); b.setText(title); b.setAllCaps(false); b.setTextSize(13);
        b.setTypeface(android.graphics.Typeface.create("sans-serif-medium",android.graphics.Typeface.BOLD));
        b.setTextColor(primary?0xffffffff:TEXT);
        b.setBackground(round(primary?BLUE:PANEL2,dp(10)));
        b.setPadding(dp(10),0,dp(10),0);
        if(Build.VERSION.SDK_INT>=21)b.setStateListAnimator(null);
        return b;
    }
    private void setToggleStyle(Button target,boolean active) {
        target.setBackground(round(active?GREEN:PANEL2,dp(10)));
        target.setTextColor(active?0xff07140F:TEXT);
    }
    private TextView pill(String value,int background,int foreground) {
        TextView t=label(value,9,foreground,true); t.setPadding(dp(9),dp(6),dp(9),dp(6)); t.setBackground(round(background,dp(20))); return t;
    }

    private static final class PeerInfo {
        final String id,name,endpoint; final long lastSeen;
        PeerInfo(String id,String name,String endpoint,long lastSeen) {
            this.id=id;this.name=name;this.endpoint=endpoint;this.lastSeen=lastSeen;
        }
    }

    private final class DeviceDot extends View {
        private final Paint paint=new Paint(Paint.ANTI_ALIAS_FLAG);
        private final boolean online;
        private ValueAnimator animator;
        private float phase=0f;
        DeviceDot(Context c,boolean online) {
            super(c);this.online=online;
            if(online) {
                animator=ValueAnimator.ofFloat(0f,1f);
                animator.setDuration(1250);animator.setRepeatCount(ValueAnimator.INFINITE);
                animator.addUpdateListener(a->{phase=(float)a.getAnimatedValue();invalidate();});
                animator.start();
            }
        }
        @Override protected void onDraw(Canvas canvas) {
            float cx=getWidth()/2f,cy=getHeight()/2f,r=dp(4);
            if(online) {
                paint.setStyle(Paint.Style.STROKE);paint.setStrokeWidth(dp(1));
                paint.setColor(GREEN);paint.setAlpha((int)(100*(1f-phase)));
                canvas.drawCircle(cx,cy,r+dp(2)+phase*dp(3),paint);
            }
            paint.setStyle(Paint.Style.FILL);paint.setColor(online?GREEN:MUTED);paint.setAlpha(255);
            canvas.drawCircle(cx,cy,r,paint);
        }
        @Override protected void onDetachedFromWindow() {
            if(animator!=null)animator.cancel();super.onDetachedFromWindow();
        }
    }

    private final class SignalPulseView extends View {
        private final Paint paint=new Paint(Paint.ANTI_ALIAS_FLAG);
        private ValueAnimator animator;
        private float phase=0f;
        private boolean active=false;
        SignalPulseView(Context c){super(c);}
        void setActive(boolean value) {
            active=value;
            if(value&&animator==null) {
                animator=ValueAnimator.ofFloat(0f,1f);animator.setDuration(1150);
                animator.setRepeatCount(ValueAnimator.INFINITE);
                animator.addUpdateListener(a->{phase=(float)a.getAnimatedValue();invalidate();});
                animator.start();
            } else if(!value&&animator!=null) {
                animator.cancel();animator=null;phase=0f;invalidate();
            }
        }
        @Override protected void onDraw(Canvas c) {
            super.onDraw(c);
            float cx=getWidth()/2f,cy=getHeight()/2f;
            paint.setStyle(Paint.Style.STROKE);paint.setStrokeWidth(getResources().getDisplayMetrics().density*1.6f);
            paint.setStrokeCap(Paint.Cap.ROUND);
            for(int i=0;i<2;i++) {
                float f=(phase+i*0.5f)%1f;
                paint.setColor(BLUE);paint.setAlpha(active?(int)(220*(1f-f)):90);
                float radius=dp(4)+f*dp(10);
                c.drawArc(cx-radius,cy-radius,cx+radius,cy+radius,-55,110,false,paint);
            }
            paint.setStyle(Paint.Style.FILL);paint.setColor(active?GREEN:MUTED);
            c.drawCircle(cx,cy,getResources().getDisplayMetrics().density*2.2f,paint);
        }
        @Override protected void onDetachedFromWindow() {
            if(animator!=null){animator.cancel();animator=null;}
            super.onDetachedFromWindow();
        }
    }

    private final class BrandMark extends View {
        private final Paint p=new Paint(Paint.ANTI_ALIAS_FLAG);
        BrandMark(Context c) { super(c); }
        @Override protected void onDraw(Canvas c) {
            super.onDraw(c);
            float side=Math.min(getWidth(),getHeight()), scale=side/48f;
            c.save();
            c.translate((getWidth()-side)/2f,(getHeight()-side)/2f);
            c.scale(scale,scale);
            p.setStyle(Paint.Style.STROKE);
            p.setStrokeWidth(2.4f);
            p.setStrokeCap(Paint.Cap.ROUND);
            p.setStrokeJoin(Paint.Join.ROUND);
            p.setColor(BLUE);
            c.drawRoundRect(2,6,18,19,2.5f,2.5f,p);
            c.drawLine(10,19,10,22,p);
            c.drawLine(6,22,14,22,p);
            c.drawRoundRect(30,6,46,19,2.5f,2.5f,p);
            c.drawLine(38,19,38,22,p);
            c.drawLine(34,22,42,22,p);
            c.drawLine(18,12.5f,30,12.5f,p);
            p.setStyle(Paint.Style.FILL);
            p.setColor(BLUE);
            c.drawCircle(24,12.5f,2.8f,p);
            p.setStyle(Paint.Style.STROKE);
            p.setColor(BLUE);
            c.drawLine(24,16,24,27,p);
            c.drawRoundRect(17,27,31,46,3,3,p);
            p.setStrokeWidth(1.7f);
            c.drawLine(21,31,27,31,p);
            p.setStyle(Paint.Style.FILL);
            p.setColor(BLUE);
            c.drawCircle(24,42,1.2f,p);
            c.restore();
        }
    }

    @Override protected void onActivityResult(int requestCode,int resultCode,Intent data) {
        super.onActivityResult(requestCode,resultCode,data);
        if(requestCode==SAVE_FILE) {
            if(resultCode==RESULT_OK&&data!=null&&data.getData()!=null)copyToPhone(data.getData());
            return;
        }
        if(requestCode!=PICK_FOLDER||resultCode!=RESULT_OK||data==null)return;
        Uri uri=data.getData();
        int flags=data.getFlags()&(Intent.FLAG_GRANT_READ_URI_PERMISSION|Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
        try {
            getContentResolver().takePersistableUriPermission(uri,flags);
            boolean exists=false;
            for(Uri existing:selectedTrees)if(existing.equals(uri)){exists=true;break;}
            if(!exists)selectedTrees.add(uri);
            saveFolders();
            if(shareRequested)updateShareServiceFolders();
            renderTab(currentTab);
            if(autoShareSwitch!=null&&autoShareSwitch.isChecked())startShareServer();
        } catch(SecurityException e) { Toast.makeText(this,"Folder permission error: "+e.getMessage(),Toast.LENGTH_LONG).show(); }
    }

    private void loadSavedFolders(SharedPreferences prefs) {
        selectedTrees.clear();
        String json=prefs.getString("folder_uris",null);
        try {
            if(json!=null) { JSONArray a=new JSONArray(json); for(int i=0;i<a.length();i++)selectedTrees.add(Uri.parse(a.getString(i))); }
            else { String legacy=prefs.getString("folder_uri",null); if(legacy!=null)selectedTrees.add(Uri.parse(legacy)); }
        } catch(Exception ignored) {}
    }
    private void saveFolders() {
        JSONArray a=new JSONArray(); for(Uri uri:selectedTrees)a.put(uri.toString());
        getSharedPreferences("savlink",MODE_PRIVATE).edit().putString("folder_uris",a.toString()).apply();
    }
    private void manageFolders() {
        if(selectedTrees.isEmpty()){Toast.makeText(this,"No folders to manage",Toast.LENGTH_SHORT).show();return;}
        String[] labels=new String[selectedTrees.size()];
        for(int i=0;i<selectedTrees.size();i++)labels[i]=(i+1)+". "+selectedTrees.get(i).getLastPathSegment();
        new AlertDialog.Builder(this).setTitle("Remove a shared folder").setItems(labels,(dialog,which)->{
            selectedTrees.remove(which); saveFolders(); if(shareRequested)updateShareServiceFolders();
            renderTab(currentTab); if(selectedTrees.isEmpty()&&!FullStorage.enabled(this))stopShareServer();
        }).setNegativeButton("Close",null).show();
    }

    private void startDiscovery() {
        if(running)return;
        running=true;
        if(discoverButton!=null){discoverButton.setText("Discovery active");setToggleStyle(discoverButton,true);}
        if(discoveryIndicator!=null) {
            discoveryIndicator.setBackground(round(GREEN,dp(8)));
            animateDiscoveryIndicator();
        }
        if(statusView!=null)statusView.setText("Searching local network…");
        try {
            WifiManager wifi=(WifiManager)getApplicationContext().getSystemService(WIFI_SERVICE);
            if(wifi!=null) { lock=wifi.createMulticastLock("savlink-discovery"); lock.setReferenceCounted(false); lock.acquire(); }
        } catch(Exception e) {
            running=false;
            if(discoveryIndicator instanceof SignalPulseView)
                ((SignalPulseView)discoveryIndicator).setActive(false);
            if(statusView!=null)statusView.setText("Multicast permission error: "+e.getMessage());
            return;
        }
        deviceUiHandler.removeCallbacks(deviceRefresh);
        deviceUiHandler.post(deviceRefresh);
        new Thread(this::discoveryLoop,"SavLink-Discovery").start();
    }
    private void stopDiscovery() {
        running=false; deviceUiHandler.removeCallbacks(deviceRefresh); if(socket!=null)socket.close();
        if(lock!=null&&lock.isHeld())lock.release();
        if(discoverButton!=null){discoverButton.setText("Start discovery");setToggleStyle(discoverButton,false);}
        if(discoveryIndicator instanceof SignalPulseView)
            ((SignalPulseView)discoveryIndicator).setActive(false);
        if(statusView!=null)statusView.setText("Discovery paused");
    }
    private void discoveryLoop() {
        try {
            InetAddress group=InetAddress.getByName(GROUP);
            socket=new MulticastSocket(null); socket.setReuseAddress(true);
            socket.bind(new InetSocketAddress(PORT));
            int joined=0;
            for(NetworkInterface n:Collections.list(NetworkInterface.getNetworkInterfaces())) {
                try { if(n.isUp()&&!n.isLoopback()&&n.supportsMulticast()) { socket.joinGroup(new InetSocketAddress(group,PORT),n); joined++; } }
                catch(IOException ignored) {}
            }
            if(joined==0)socket.joinGroup(group);
            byte[] receive=new byte[512];
            runOnUiThread(()->{if(statusView!=null)statusView.setText("Listening for SavLink devices");});
            while(running&&!socket.isClosed()) {
                try {
                    DatagramPacket packet=new DatagramPacket(receive,receive.length);
                    socket.setSoTimeout(300); socket.receive(packet);
                    String msg=new String(packet.getData(),packet.getOffset(),packet.getLength(),StandardCharsets.UTF_8);
                    String[] parts=msg.split("\\|",-1);
                    if(parts.length==4&&"SAVLINK/1".equals(parts[0])&&parts[1].length()==32&&!parts[1].equals(deviceId)) {
                        String endpoint=packet.getAddress().getHostAddress()+":"+parts[3];
                        if(!"45823".equals(parts[3])&&getSharedPreferences("savlink_trust",MODE_PRIVATE).contains(parts[1]))
                            getSharedPreferences("savlink_endpoints",MODE_PRIVATE).edit().putString(parts[1],endpoint).apply();
                        if("45823".equals(parts[3])) synchronized(peers) {
                            PeerInfo old=peers.get(parts[1]);
                            if(old!=null)endpoint=old.endpoint;
                        }
                        synchronized(peers){peers.put(parts[1],new PeerInfo(parts[1],parts[2],endpoint,System.currentTimeMillis()));}
                        runOnUiThread(()->refreshDeviceGroups());
                    }
                } catch(SocketTimeoutException ignored) {}
            }
        } catch(Exception e) { if(running)runOnUiThread(()->{if(statusView!=null)statusView.setText("Discovery unavailable on this network: "+e.getMessage());}); }
        finally {
            if(socket!=null){socket.close();socket=null;}
            if(lock!=null&&lock.isHeld())lock.release();
            running=false;
            deviceUiHandler.removeCallbacks(deviceRefresh);
            runOnUiThread(()->{
                if(discoverButton!=null){discoverButton.setText("Start discovery");setToggleStyle(discoverButton,false);}
                if(discoveryIndicator instanceof SignalPulseView)
                    ((SignalPulseView)discoveryIndicator).setActive(false);
            });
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
        if(selectedTrees.isEmpty()&&!FullStorage.enabled(this)){if(shareView!=null)shareView.setText("Add at least one folder before sharing");beginDiscoveryWhenReady();return;}
        if(identity==null){if(shareView!=null)shareView.setText("Device identity unavailable");beginDiscoveryWhenReady();return;}
        if(shareRequested)return;
        shareRequested=true;
        getSharedPreferences("savlink",MODE_PRIVATE).edit().putBoolean("sharing_enabled",true).apply();
        if(shareButton!=null){shareButton.setText("Starting sharing");setToggleStyle(shareButton,true);}
        if(shareView!=null)shareView.setText("Starting secure sharing service…");
        if(heroStatus!=null)heroStatus.setText("Starting phone sharing…");
        Intent service=new Intent(this,SavLinkShareService.class).setAction(SavLinkShareService.ACTION_START);
        if(Build.VERSION.SDK_INT>=26)startForegroundService(service);else startService(service);
    }
    private void updateShareServiceFolders() {
        Intent update=new Intent(this,SavLinkShareService.class).setAction(SavLinkShareService.ACTION_UPDATE); startService(update);
    }
    private void beginDiscoveryWhenReady() {
        if(waitForShareBeforeDiscovery){waitForShareBeforeDiscovery=false;startDiscovery();}
    }
    private void stopShareServer() {
        shareRequested=false;
        getSharedPreferences("savlink",MODE_PRIVATE).edit().putBoolean("sharing_enabled",false).apply();
        stopService(new Intent(this,SavLinkShareService.class));
        if(shareButton!=null){shareButton.setText("Start sharing");setToggleStyle(shareButton,false);}
        if(shareView!=null)shareView.setText("Stopping background sharing service…");
        if(heroStatus!=null)heroStatus.setText("Sharing is stopped");
    }
    @Override protected void onDestroy() {
        stopDiscovery();
        try{unregisterReceiver(shareStatusReceiver);}catch(IllegalArgumentException ignored){}
        super.onDestroy();
    }
}
