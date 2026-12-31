package mw.savlink.android;

import android.content.Context;
import android.content.SharedPreferences;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.os.*;
import android.os.storage.StorageManager;
import android.provider.DocumentsContract.Document;
import android.provider.DocumentsContract.Root;
import android.provider.DocumentsProvider;
import android.system.ErrnoException;
import android.system.OsConstants;
import android.webkit.MimeTypeMap;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Shows each trusted PC in the Files app and file pickers. Read-only. Document ID = deviceId:path */
public final class SavLinkDocumentsProvider extends DocumentsProvider {
    private static final String[] ROOTS={Root.COLUMN_ROOT_ID,Root.COLUMN_DOCUMENT_ID,Root.COLUMN_TITLE,
        Root.COLUMN_SUMMARY,Root.COLUMN_FLAGS,Root.COLUMN_ICON};
    private static final String[] DOCS={Document.COLUMN_DOCUMENT_ID,Document.COLUMN_DISPLAY_NAME,
        Document.COLUMN_MIME_TYPE,Document.COLUMN_SIZE,Document.COLUMN_FLAGS,Document.COLUMN_LAST_MODIFIED};
    private final Map<String,RemotePcClient> clients=new HashMap<>();

    @Override public boolean onCreate() { return true; }

    static String authority(Context c) { return c.getPackageName()+".documents"; }

    private static Set<String> trustedIds(Context c) {
        Set<String> ids=new TreeSet<>();
        for(String key:c.getSharedPreferences("savlink_trust",Context.MODE_PRIVATE).getAll().keySet())
            if(!key.endsWith("_fp")&&!key.endsWith("_name"))ids.add(key);
        return ids;
    }
    private String name(String id) {
        return getContext().getSharedPreferences("savlink_trust",Context.MODE_PRIVATE).getString(id+"_name","SavLink PC");
    }

    @Override public Cursor queryRoots(String[] projection) {
        MatrixCursor result=new MatrixCursor(projection!=null?projection:ROOTS);
        for(String id:trustedIds(getContext())) {
            MatrixCursor.RowBuilder row=result.newRow();
            row.add(Root.COLUMN_ROOT_ID,id);
            row.add(Root.COLUMN_DOCUMENT_ID,id+":");
            row.add(Root.COLUMN_TITLE,name(id));
            row.add(Root.COLUMN_SUMMARY,"SavLink");
            row.add(Root.COLUMN_FLAGS,Root.FLAG_SUPPORTS_IS_CHILD);
            row.add(Root.COLUMN_ICON,getContext().getApplicationInfo().icon);
        }
        return result;
    }

    private static String[] split(String documentId) throws FileNotFoundException {
        int colon=documentId.indexOf(':');
        if(colon<1)throw new FileNotFoundException("Unknown document");
        return new String[]{documentId.substring(0,colon),documentId.substring(colon+1)};
    }

    private synchronized RemotePcClient client(String id) throws IOException {
        if(!trustedIds(getContext()).contains(id)) {
            RemotePcClient old=clients.remove(id); if(old!=null)old.close();
            throw new FileNotFoundException("This PC is no longer trusted");
        }
        RemotePcClient client=clients.get(id);
        if(client!=null&&!client.isBroken())return client;
        if(client!=null)client.close();
        SharedPreferences endpoints=getContext().getSharedPreferences("savlink_endpoints",Context.MODE_PRIVATE);
        String endpoint=endpoints.getString(id,null);
        try {
            AndroidIdentity identity=new AndroidIdentity(getContext());
            if(endpoint!=null) try { return connect(identity,id,endpoint); } catch(IOException ignored) {}
            endpoint=discover(id);
            endpoints.edit().putString(id,endpoint).apply();
            return connect(identity,id,endpoint);
        } catch(IOException e) { throw e; }
        catch(Exception e) { throw new IOException(e.getMessage(),e); }
    }

    private RemotePcClient connect(AndroidIdentity identity,String id,String endpoint) throws Exception {
        int colon=endpoint.lastIndexOf(':');
        RemotePcClient client=new RemotePcClient(identity,endpoint.substring(0,colon),
            Integer.parseInt(endpoint.substring(colon+1)),id);
        clients.put(id,client);
        return client;
    }

    // The PC's address may have changed: listen briefly for its announcement.
    private String discover(String id) throws IOException {
        android.net.wifi.WifiManager wifi=(android.net.wifi.WifiManager)getContext().getApplicationContext().getSystemService(Context.WIFI_SERVICE);
        android.net.wifi.WifiManager.MulticastLock lock=wifi.createMulticastLock("savlink-files");
        lock.acquire();
        try(MulticastSocket socket=new MulticastSocket(null)) {
            socket.setReuseAddress(true);
            socket.bind(new InetSocketAddress(45821));
            InetSocketAddress group=new InetSocketAddress(InetAddress.getByName("239.255.42.99"),45821);
            for(NetworkInterface n:Collections.list(NetworkInterface.getNetworkInterfaces())) {
                try { if(n.isUp()&&!n.isLoopback()&&n.supportsMulticast())socket.joinGroup(group,n); }
                catch(IOException ignored) {}
            }
            socket.setSoTimeout(500);
            byte[] buffer=new byte[512];
            long end=SystemClock.elapsedRealtime()+5000;
            while(SystemClock.elapsedRealtime()<end) {
                DatagramPacket packet=new DatagramPacket(buffer,buffer.length);
                try { socket.receive(packet); } catch(SocketTimeoutException e) { continue; }
                String[] p=new String(buffer,0,packet.getLength(),StandardCharsets.UTF_8).split("\\|",-1);
                if(p.length==4&&"SAVLINK/1".equals(p[0])&&id.equals(p[1])&&!"45823".equals(p[3]))
                    return packet.getAddress().getHostAddress()+":"+p[3];
            }
        } finally { lock.release(); }
        throw new FileNotFoundException(name(id)+" is offline");
    }

    private List<RemotePcClient.Entry> list(String id,String path) throws FileNotFoundException {
        try { return client(id).list(path); }
        catch(IOException e) { throw new FileNotFoundException(e.getMessage()); }
    }

    private RemotePcClient.Entry find(String id,String path) throws FileNotFoundException {
        int slash=path.lastIndexOf('/');
        String leaf=path.substring(slash+1);
        for(RemotePcClient.Entry e:list(id,slash<0?"":path.substring(0,slash)))
            if(e.name.equals(leaf))return e;
        throw new FileNotFoundException("Not found: "+leaf);
    }

    private static String mime(String name,boolean directory) {
        if(directory)return Document.MIME_TYPE_DIR;
        String ext=name.substring(name.lastIndexOf('.')+1).toLowerCase(Locale.ROOT);
        String type=MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext);
        return type!=null?type:"application/octet-stream";
    }

    private static void add(MatrixCursor cursor,String documentId,String name,boolean directory,Long size) {
        MatrixCursor.RowBuilder row=cursor.newRow();
        row.add(Document.COLUMN_DOCUMENT_ID,documentId);
        row.add(Document.COLUMN_DISPLAY_NAME,name);
        row.add(Document.COLUMN_MIME_TYPE,mime(name,directory));
        row.add(Document.COLUMN_SIZE,directory?null:size);
        row.add(Document.COLUMN_FLAGS,0);
    }

    @Override public Cursor queryDocument(String documentId,String[] projection) throws FileNotFoundException {
        MatrixCursor result=new MatrixCursor(projection!=null?projection:DOCS);
        String[] d=split(documentId);
        if(d[1].isEmpty())add(result,documentId,name(d[0]),true,null);
        else { RemotePcClient.Entry e=find(d[0],d[1]); add(result,documentId,e.name,e.directory,e.size); }
        return result;
    }

    @Override public Cursor queryChildDocuments(String parentId,String[] projection,String sort) throws FileNotFoundException {
        MatrixCursor result=new MatrixCursor(projection!=null?projection:DOCS);
        String[] d=split(parentId);
        for(RemotePcClient.Entry e:list(d[0],d[1]))
            add(result,d[0]+":"+(d[1].isEmpty()?e.name:d[1]+"/"+e.name),e.name,e.directory,e.size);
        return result;
    }

    @Override public boolean isChildDocument(String parentId,String documentId) {
        return documentId.startsWith(parentId.endsWith(":")?parentId:parentId+"/");
    }

    @Override public ParcelFileDescriptor openDocument(String documentId,String mode,CancellationSignal signal) throws FileNotFoundException {
        if(!"r".equals(mode))throw new FileNotFoundException("PC files are read-only for now; save a copy to edit it");
        String[] d=split(documentId);
        long size=find(d[0],d[1]).size;
        try {
            RemotePcClient client=client(d[0]);
            final long[] handle={client.openRead(d[1])};
            HandlerThread thread=new HandlerThread("SavLink-File");
            thread.start();
            StorageManager storage=(StorageManager)getContext().getSystemService(Context.STORAGE_SERVICE);
            return storage.openProxyFileDescriptor(ParcelFileDescriptor.MODE_READ_ONLY,new ProxyFileDescriptorCallback() {
                private byte[] cache=new byte[0];
                private long cacheAt;
                @Override public long onGetSize() { return size; }
                @Override public int onRead(long offset,int length,byte[] data) throws ErrnoException {
                    int total=0;
                    try {
                        while(total<length&&offset+total<size) {
                            long at=offset+total;
                            if(at<cacheAt||at>=cacheAt+cache.length) {
                                // Fetch an aligned 4 MiB window. Video players commonly issue
                                // many small sequential reads; batching them avoids
                                // a TLS round-trip for every small callback.
                                long windowStart=(at/RemotePcClient.CHUNK)*RemotePcClient.CHUNK;
                                int wanted=(int)Math.min(RemotePcClient.CHUNK,size-windowStart);
                                byte[] fetched;
                                try {
                                    fetched=client.read(handle[0],windowStart,wanted);
                                } catch(IOException firstFailure) {
                                    // READ is offset-based, so safely reconnect, reopen
                                    // the same path, and retry this exact range once.
                                    try {
                                        handle[0]=client.openRead(d[1]);
                                        fetched=client.read(handle[0],windowStart,wanted);
                                    } catch(IOException retryFailure) {
                                        retryFailure.addSuppressed(firstFailure);
                                        throw retryFailure;
                                    }
                                }
                                cacheAt=windowStart;
                                cache=fetched;
                                if(cache.length==0)break;
                            }
                            int from=(int)(at-cacheAt), n=Math.min(length-total,cache.length-from);
                            System.arraycopy(cache,from,data,total,n);
                            total+=n;
                        }
                    } catch(IOException e) { throw new ErrnoException("read",OsConstants.EIO); }
                    return total;
                }
                @Override public void onRelease() {
                    try { client.closeHandle(handle[0]); } catch(IOException ignored) {}
                    thread.quitSafely();
                }
            },new Handler(thread.getLooper()));
        } catch(IOException e) { throw new FileNotFoundException(e.getMessage()); }
    }
}
