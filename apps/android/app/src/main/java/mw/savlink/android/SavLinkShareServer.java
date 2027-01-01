package mw.savlink.android;

import android.content.ContentResolver;
import android.content.Context;
import android.database.Cursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.provider.DocumentsContract;
import android.provider.OpenableColumns;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructStat;
import android.system.ErrnoException;
import org.conscrypt.Conscrypt;
import android.os.Build;
import android.util.Log;
import javax.net.ssl.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

final class SavLinkShareServer {
    interface Status { void update(String text); }
    private static final int PORT=45825, HEADER=24, MAX=4*1024*1024, CHUNK=1024*1024;
    // A Windows mount opens several authenticated filesystem sessions; leave room for two mounts.
    private static final int MAX_CLIENTS=16;
    private static final String EXPORTER="EXPERIMENTAL-SAVLINK-SESSION-AUTH-v1";
    private static final int OP_LIST=10, OP_STAT=11, OP_OPEN=12, OP_READ=13, OP_WRITE=14,
        OP_MKDIR=16, OP_RENAME=17, OP_REMOVE=18, OP_FLUSH=19, OP_CLOSE=20, OP_LOCK=21, OP_UNLOCK=22;
    private final Context context;
    private final AndroidIdentity identity;
    private volatile List<TreeRoot> trees=Collections.emptyList();
    private static final long PATH_CACHE_TTL_MS=3000;
    private static final int PATH_CACHE_LIMIT=512;
    private final LinkedHashMap<String,PathCacheEntry> pathCache=new LinkedHashMap<>(64,0.75f,true);
    private final Object pathCacheLock=new Object();
    private final ContentResolver resolver;
    private final Status status;
    private volatile boolean running=true;
    private volatile ServerSocket listener;
    private final Set<SSLSocket> clients=ConcurrentHashMap.newKeySet();
    private volatile String sessionStage="idle";
    private final Object mutationLock=new Object();

    private static final class SessionState {
        final Map<Long,ParcelFileDescriptor> handles=new ConcurrentHashMap<>();
        final Map<Long,Uri> handleUris=new ConcurrentHashMap<>();
        final Map<Long,InputStream> streams=new ConcurrentHashMap<>();
        final Map<Long,Long> streamPositions=new ConcurrentHashMap<>();
        long nextHandle=1;
        void closeAll() {
            for(ParcelFileDescriptor fd:handles.values()) try{fd.close();}catch(Exception ignored){}
            for(InputStream stream:streams.values()) try{stream.close();}catch(Exception ignored){}
            handles.clear();
            handleUris.clear();
            streams.clear();
            streamPositions.clear();
        }
    }

    SavLinkShareServer(Context c, AndroidIdentity i, List<Uri> selectedTrees, Status s) {
        context=c.getApplicationContext(); identity=i; resolver=context.getContentResolver(); status=s;
        trees=buildRoots(selectedTrees);
    }

    void start() {
        new Thread(() -> {
            String stopMessage="Share server stopped";
            try {
                SSLContext tls=identity.serverTlsContext();
                SSLServerSocket server=(SSLServerSocket)tls.getServerSocketFactory().createServerSocket();
                server.setReuseAddress(true);
                server.bind(new InetSocketAddress(PORT),8);
                server.setEnabledProtocols(new String[]{"TLSv1.3"});
                listener=server;
                if(!running) { server.close(); return; }
                status.update("Phone share server listening on port "+PORT);
                while(running) {
                    SSLSocket client=(SSLSocket)server.accept();
                    if(clients.size()>=MAX_CLIENTS) {
                        Log.w("SavLinkShare","Connection limit reached; rejecting additional client (limit="+MAX_CLIENTS+")");
                        status.update("Share server is at connection capacity ("+MAX_CLIENTS+"). Close an unused mount and retry.");
                        try { client.close(); } catch(Exception ignored) {}
                        continue;
                    }
                    clients.add(client);
                    new Thread(() -> serve(client), "SavLink-Share-Client").start();
                }
            } catch(Exception e) {
                if(running) stopMessage="Share server stopped: "+e.getMessage();
            } finally {
                running=false;
                listener=null;
                for(SSLSocket client:clients) try { client.close(); } catch(Exception ignored) {}
                clients.clear();
                status.update(stopMessage);
            }
        },"SavLink-Share-Listener").start();
    }

    void stop() {
        running=false;
        ServerSocket server=listener;
        if(server!=null) try { server.close(); } catch(Exception ignored) {}
        for(SSLSocket client:clients) try { client.close(); } catch(Exception ignored) {}
    }

    private void serve(SSLSocket socket) {
        String stage="TLS handshake";
        SessionState session=new SessionState();
        try(SSLSocket s=socket) {
            // Keep the authenticated filesystem channel alive while the mounted drive is idle.
            s.setSoTimeout(20000);
            s.setTcpNoDelay(true);
            s.setKeepAlive(true);
            s.setEnabledProtocols(new String[]{"TLSv1.3"});
            status.update("Incoming connection: starting TLS 1.3 handshake");
            s.startHandshake();
            stage="SavLink identity authentication";
            status.update("TLS 1.3 established; verifying trusted Windows identity");
            authenticate(s);
            s.setSoTimeout(0);
            stage="filesystem session";
            status.update("Authenticated Windows PC connected. Serving selected folder.");
            DataInputStream in=new DataInputStream(new BufferedInputStream(s.getInputStream()));
            DataOutputStream out=new DataOutputStream(new BufferedOutputStream(s.getOutputStream()));
            while(true) {
                byte[] h=new byte[HEADER]; in.readFully(h);
                if(h[0]!='S'||h[1]!='V'||h[2]!='L'||h[3]!='K'||u16(h,4)!=1||u16(h,8)!=0||u16(h,10)!=0)
                    throw new IOException("Invalid SavLink frame header");
                int op=u16(h,6); long request=u64(h,12); long n=u32(h,20);
                if(request==0||n>MAX) throw new IOException("Invalid SavLink frame size or request ID");
                byte[] payload=new byte[(int)n]; in.readFully(payload);
                if(op==OP_CLOSE && payload.length==0) {
                    writeFrame(out,100,1,request,new byte[0]); break;
                }
                try {
                    byte[] result=dispatch(session,op,payload);
                    writeFrame(out,100,1,request,result);
                } catch(Exception e) {
                    writeFrame(out,101,1,request,e.getMessage()==null?new byte[0]:e.getMessage().getBytes(StandardCharsets.UTF_8));
                }
            }
        } catch(EOFException e) {
            status.update("Windows disconnected from phone share.");
        } catch(Exception e) {
            StringWriter trace=new StringWriter();
            e.printStackTrace(new PrintWriter(trace));
            String detail=e.getClass().getSimpleName()+": "+String.valueOf(e.getMessage());
            Log.e("SavLinkShare", "Session failed during "+stage, e);
            status.update("Share session failed during "+stage+" â€” "+detail+"\n\nFull diagnostic:\n"+trace.toString());
        } finally { session.closeAll(); clients.remove(socket); }
    }

    private void authenticate(SSLSocket socket) throws Exception {
        DataInputStream in=new DataInputStream(socket.getInputStream());
        DataOutputStream out=new DataOutputStream(socket.getOutputStream());
        byte[] clientNonce=new byte[32];
        String clientId=readHello(in,clientNonce);
        byte[] serverNonce=new byte[32]; new SecureRandom().nextBytes(serverNonce);
        writeHello(out,identity.id(),serverNonce);
        if(clientId.equals(identity.id())) throw new IOException("Refusing self-connection");
        final byte[] exporter;
        try {
            exporter=Conscrypt.exportKeyingMaterial(socket,EXPORTER,null,32);
        } catch(Exception e) {
            throw new IOException("TLS exporter unavailable on this Android TLS provider: "+e.getClass().getSimpleName()+": "+e.getMessage(),e);
        }
        byte[] transcript=transcript(clientId,identity.id(),exporter,clientNonce,serverNonce);
        String pinned=identity.trustedKey(clientId);
        if(pinned==null) throw new IOException("Windows PC is not paired with this phone. Pair devices first.");
        byte[] signature=readBlob(in);
        if(!AndroidIdentity.verify(pinned,transcript,signature)) throw new IOException("Windows PC identity signature rejected");
        writeBlob(out,identity.sign(transcript));
    }

    private String readHello(DataInputStream in,byte[] nonce) throws IOException {
        int len=in.readUnsignedShort();
        if(len<1||len>128) throw new IOException("Invalid peer device ID length");
        byte[] id=new byte[len]; in.readFully(id);
        in.readFully(nonce);
        return new String(id,StandardCharsets.US_ASCII);
    }
    private void writeHello(DataOutputStream out,String id,byte[] nonce) throws IOException {
        byte[] b=id.getBytes(StandardCharsets.US_ASCII);
        out.writeShort(b.length); out.write(b); out.write(nonce); out.flush();
    }
    private static byte[] transcript(String client,String server,byte[] exporter,byte[] cn,byte[] sn) throws IOException {
        ByteArrayOutputStream b=new ByteArrayOutputStream(); DataOutputStream d=new DataOutputStream(b);
        d.write("SAVLINK-SESSION-AUTH-v1".getBytes(StandardCharsets.US_ASCII)); d.writeByte(0);
        writeString(d,client); writeString(d,server); d.write(exporter); d.write(cn); d.write(sn); return b.toByteArray();
    }
    private static void writeString(DataOutputStream d,String s) throws IOException {
        byte[] b=s.getBytes(StandardCharsets.US_ASCII); if(b.length<1||b.length>128) throw new IOException("Bad device ID");
        d.writeShort(b.length); d.write(b);
    }
    private static byte[] readBlob(DataInputStream in) throws IOException {
        int n=in.readInt(); if(n!=64) throw new IOException("Invalid authentication signature size");
        byte[] b=new byte[n]; in.readFully(b); return b;
    }
    private static void writeBlob(DataOutputStream out,byte[] b) throws IOException {
        out.writeInt(b.length); out.write(b); out.flush();
    }

    private byte[] dispatch(SessionState session,int op,byte[] p) throws Exception {
        if(op==OP_WRITE||op==OP_MKDIR||op==OP_RENAME||op==OP_REMOVE||op==OP_FLUSH) {
            synchronized(mutationLock) { return dispatchInternal(session,op,p); }
        }
        return dispatchInternal(session,op,p);
    }

    private byte[] dispatchInternal(SessionState session,int op,byte[] p) throws Exception {
        Reader r=new Reader(p); Writer w=new Writer();
        if(op==OP_WRITE||op==OP_MKDIR||op==OP_RENAME||op==OP_REMOVE||op==OP_FLUSH) requireWritable();
        if(FullStorage.enabled(context)) {
            byte[] done=fullStorage(session,op,r,p);
            if(done!=null) return done;
        }
        switch(op) {
        case OP_LIST: {
            String path=new String(p,StandardCharsets.UTF_8);
            path=path.replace('\\','/').replaceAll("^/+","");
            List<Child> children=path.isEmpty()?listRootChildren():listChildren(resolve(path));
            long folders=children.stream().filter(c -> c.directory).count();
            status.update("Directory listing: "+(path.isEmpty()?"/":path)+" — "+children.size()+" entries ("+folders+" folders, "+(children.size()-folders)+" files)");
            w.u32(children.size());
            for(Child c:children) {
                w.string16(c.name); w.u8(c.directory?1:0); w.u64(c.size);
            }
            return w.bytes();
        }
        case OP_STAT: {
            Uri doc=resolve(r.string()); Meta m=metadata(doc);
            w.u8(m.directory?1:0); w.u64(m.size); w.u64(m.modifiedNs); w.u32(0);
            return w.bytes();
        }
        case OP_OPEN: {
            String path=r.string(); int access=r.u8(), create=r.u8(); r.done();
            if(access<1||access>3||create>4) throw new IOException("Invalid OPEN mode");
            if(access!=1) requireWritable();
            Uri doc;
            boolean exists=true;
            try { doc=resolve(path); } catch(FileNotFoundException e) { exists=false; doc=null; }
            if(create==0||create==4) { if(!exists) throw new FileNotFoundException("File not found: "+path); }
            if(create==1 && exists) throw new IOException("File already exists: "+path);
            if(!exists) {
                if(create!=1&&create!=2&&create!=3) throw new FileNotFoundException(path);
                requireInsideFolder(path);
                String name=leaf(path); Uri parent=resolve(parent(path));
                doc=DocumentsContract.createDocument(resolver,parent,"application/octet-stream",name);
                if(doc==null) throw new IOException("Provider refused to create file");
            }
            if(metadata(doc).directory) throw new IOException("Cannot OPEN a directory as a file");
            ParcelFileDescriptor fd=null;
            if(access==1) {
                // Keep a read-only descriptor only when it refers to a seekable regular file;
                // close pipes immediately and fall back to ContentResolver streams.
                try {
                    ParcelFileDescriptor candidate=resolver.openFileDescriptor(doc,"r");
                    if(candidate!=null) {
                        StructStat st=Os.fstat(candidate.getFileDescriptor());
                        if(OsConstants.S_ISREG(st.st_mode)) fd=candidate;
                        else candidate.close();
                    }
                } catch(Exception ignored) {
                    if(fd!=null) { try{fd.close();}catch(Exception ignored2){} fd=null; }
                }
            } else {
                try { fd=resolver.openFileDescriptor(doc,"rw"); }
                catch(SecurityException|UnsupportedOperationException e) {
                    throw new IOException("Access denied opening document for writing: "+e.getMessage(),e);
                }
                if(fd==null) throw new IOException("Access denied: could not open selected document for writing");
            }
            if(create==2||create==4) {
                if(fd==null) throw new IOException("Truncation requires a writable document handle");
                Os.ftruncate(fd.getFileDescriptor(),0);
            }
            long handle=session.nextHandle++;
            if(fd!=null) session.handles.put(handle,fd);
            else if(access==1) {
                InputStream stream=resolver.openInputStream(doc);
                if(stream==null) throw new IOException("Storage provider returned no readable stream");
                session.streams.put(handle,stream);
                session.streamPositions.put(handle,0L);
            }
            session.handleUris.put(handle,doc);
            w.u64(handle); return w.bytes();
        }
        case OP_READ: {
            long h=r.u64(), off=r.u64(); int len=(int)r.u32(); r.done();
            if(off<0) throw new IOException("READ offset is out of range");
            if(len<0||len>CHUNK) throw new IOException("READ chunk exceeds 1 MiB");
            Uri doc=session.handleUris.get(h);
            if(doc==null) throw new IOException("Unknown or closed file handle");
            ParcelFileDescriptor fd=session.handles.get(h);
            if(fd!=null) {
                try { return readDescriptorAt(fd,off,len); }
                catch(ErrnoException e) {
                    if(e.errno!=OsConstants.ESPIPE && e.errno!=OsConstants.EINVAL) throw new IOException("Read failed: "+e.getMessage(),e);
                }
            }
            InputStream stream=session.streams.get(h);
            if(stream!=null) {
                long position=session.streamPositions.getOrDefault(h,0L);
                if(off<position) {
                    stream.close();
                    stream=resolver.openInputStream(doc);
                    if(stream==null) throw new IOException("Storage provider returned no readable stream");
                    session.streams.put(h,stream);
                    position=0;
                }
                byte[] discard=new byte[8192];
                while(position<off) {
                    long skipped=stream.skip(off-position);
                    if(skipped>0) { position+=skipped; continue; }
                    int one=stream.read();
                    if(one<0) return new byte[0];
                    position++;
                }
                byte[] result=new byte[len];
                int total=0;
                while(total<len) {
                    int n=stream.read(result,total,len-total);
                    if(n<0) break;
                    if(n==0) continue;
                    total+=n; position+=n;
                }
                session.streamPositions.put(h,position);
                return total==len?result:Arrays.copyOf(result,total);
            }
            return readDocumentAt(doc,off,len);
        }
        case OP_WRITE: {
            long h=r.u64(),off=r.u64(); int len=(int)r.u32(); if(len<0||len>CHUNK) throw new IOException("WRITE chunk exceeds 1 MiB");
            byte[] data=r.raw(len); r.done(); ParcelFileDescriptor fd=needHandle(session,h);
            java.nio.ByteBuffer buffer=java.nio.ByteBuffer.wrap(data); int count=0;
            while(buffer.hasRemaining()) { int n=Os.pwrite(fd.getFileDescriptor(),buffer,off+count); if(n<=0)throw new IOException("File write did not make progress"); count+=n; }
            w.u32(count); return w.bytes();
        }
        case OP_FLUSH: { long h=r.u64(); r.done(); Os.fsync(needHandle(session,h).getFileDescriptor()); return w.bytes(); }
        case OP_CLOSE: {
            if(p.length==0) { session.closeAll(); throw new EOFException("Client closed filesystem session"); }
            long h=r.u64(); r.done(); Uri doc=session.handleUris.remove(h); if(doc==null) throw new IOException("Invalid file handle"); ParcelFileDescriptor fd=session.handles.remove(h); if(fd!=null) fd.close(); InputStream stream=session.streams.remove(h); if(stream!=null) stream.close(); session.streamPositions.remove(h); return w.bytes();
        }
        case OP_MKDIR: {
            String path=r.string(); r.done(); requireInsideFolder(path); Uri parent=resolve(parent(path));
            Uri made=DocumentsContract.createDocument(resolver,parent,DocumentsContract.Document.MIME_TYPE_DIR,leaf(path));
            if(made==null) throw new IOException("Could not create directory"); clearPathCache(); return w.bytes();
        }
        case OP_RENAME: {
            String from=r.string(),to=r.string(); int replace=r.u8(); r.done();
            if(replace>1) throw new IOException("Invalid rename flag");
            requireInsideFolder(from); requireInsideFolder(to);
            Uri source=resolve(from), sourceParent=resolve(parent(from)), targetParent=resolve(parent(to));
            Uri existing=null;
            try { existing=resolve(to); } catch(FileNotFoundException ignored) {}
            boolean same=existing!=null && existing.equals(source);
            if(existing!=null && !same && replace==0) throw new IOException("Destination already exists");
            if(same) {
                if(from.equals(to)) return w.bytes();
                source=DocumentsContract.renameDocument(resolver,source,".savlink-rename-"+System.nanoTime());
                if(source==null) throw new IOException("Provider could not rename document");
            }
            Uri backup=null;
            if(existing!=null && !same) {
                backup=DocumentsContract.renameDocument(resolver,existing,".savlink-backup-"+System.nanoTime()+"-"+leaf(to));
                if(backup==null) throw new IOException("Could not replace destination");
            }
            Uri movedSource=null;
            boolean movedAcrossParents=false;
            try {
                if(sourceParent.equals(targetParent)) {
                    Uri renamed=DocumentsContract.renameDocument(resolver,source,leaf(to));
                    if(renamed==null) throw new IOException("Provider could not rename document");
                } else {
                    movedSource=DocumentsContract.moveDocument(resolver,source,sourceParent,targetParent);
                    if(movedSource==null) throw new IOException("Provider could not move document");
                    movedAcrossParents=true;
                    Uri renamed=DocumentsContract.renameDocument(resolver,movedSource,leaf(to));
                    if(renamed==null) throw new IOException("Provider could not apply destination name");
                    movedSource=renamed;
                }
            } catch(Exception e) {
                if(movedAcrossParents && movedSource!=null) {
                    try {
                        Uri restored=DocumentsContract.moveDocument(resolver,movedSource,targetParent,sourceParent);
                        if(restored==null) throw new IOException("Provider could not move the source back to its original folder");
                        if(DocumentsContract.renameDocument(resolver,restored,leaf(from))==null)
                            throw new IOException("Provider could not restore the original source name");
                    } catch(Exception restore) {
                        Log.e("SavLinkShare","Could not restore source after failed move/rename",restore);
                        e.addSuppressed(restore);
                    }
                } else if(same) {
                    try {
                        if(DocumentsContract.renameDocument(resolver,source,leaf(from))==null)
                            throw new IOException("Provider could not restore the original source name");
                    } catch(Exception restore) {
                        Log.e("SavLinkShare","Could not restore source after failed case-only rename",restore);
                        e.addSuppressed(restore);
                    }
                }
                if(backup!=null) {
                    try {
                        if(DocumentsContract.renameDocument(resolver,backup,leaf(to))==null)
                            throw new IOException("Provider could not restore the replaced destination");
                    } catch(Exception restore) {
                        Log.e("SavLinkShare","Could not restore replaced destination after failed rename",restore);
                        e.addSuppressed(restore);
                    }
                }
                throw e;
            }
            if(backup!=null && !DocumentsContract.deleteDocument(resolver,backup))
                Log.w("SavLinkShare","Rename succeeded but the temporary destination backup could not be deleted");
            clearPathCache();
            return w.bytes();
        }
        case OP_REMOVE: {
            String path=r.string(); int recursive=r.u8(); r.done(); if(recursive>1) throw new IOException("Invalid remove flag");
            if(path.isEmpty()||path.equals(".")) throw new IOException("The shared root cannot be deleted");
            requireInsideFolder(path);
            Uri doc=resolve(path); Meta m=metadata(doc);
            if(m.directory && recursive==1) deleteTree(doc);
            else if(m.directory && !listChildren(doc).isEmpty()) throw new IOException("Directory is not empty");
            if(!DocumentsContract.deleteDocument(resolver,doc)) throw new IOException("Provider could not delete document");
            clearPathCache();
            return w.bytes();
        }
        case OP_LOCK: case OP_UNLOCK: {
            long h=r.u64(); r.u64(); long len=r.u64(); r.u8(); r.done();
            if(len==0) throw new IOException("Invalid lock range"); needHandle(session,h); return w.bytes();
        }
        default: throw new IOException("Unsupported SavLink operation "+op);
        }
    }

    // Path operations on the whole storage. READ, WRITE, FLUSH and CLOSE use the normal code.
    private byte[] fullStorage(SessionState session,int op,Reader r,byte[] p) throws Exception {
        Writer w=new Writer();
        switch(op) {
        case OP_LIST: {
            java.io.File[] children=FullStorage.existing(new String(p,StandardCharsets.UTF_8)).listFiles();
            if(children==null) throw new IOException("Access denied: folder cannot be listed");
            w.u32(children.length);
            for(java.io.File f:children) { w.string16(f.getName()); w.u8(f.isDirectory()?1:0); w.u64(f.isDirectory()?0:f.length()); }
            return w.bytes();
        }
        case OP_STAT: {
            java.io.File f=FullStorage.existing(r.string());
            w.u8(f.isDirectory()?1:0); w.u64(f.isDirectory()?0:f.length()); w.u64(f.lastModified()*1000000L); w.u32(0);
            return w.bytes();
        }
        case OP_OPEN: {
            String path=r.string(); int access=r.u8(), create=r.u8(); r.done();
            if(access<1||access>3||create>4) throw new IOException("Invalid OPEN mode");
            if(access!=1) requireWritable();
            java.io.File f=FullStorage.resolve(path);
            if(!f.exists()) {
                if(create==0||create==4) throw new FileNotFoundException("File not found: "+path);
                requireWritable();
                if(!f.createNewFile()) throw new IOException("Could not create file");
            } else if(create==1) throw new IOException("File already exists: "+path);
            if(f.isDirectory()) throw new IOException("Cannot OPEN a directory as a file");
            ParcelFileDescriptor fd=ParcelFileDescriptor.open(f,access==1?ParcelFileDescriptor.MODE_READ_ONLY:ParcelFileDescriptor.MODE_READ_WRITE);
            if(create==2||create==4) { requireWritable(); Os.ftruncate(fd.getFileDescriptor(),0); }
            long handle=session.nextHandle++;
            session.handles.put(handle,fd); session.handleUris.put(handle,Uri.fromFile(f));
            w.u64(handle); return w.bytes();
        }
        case OP_MKDIR: { String path=r.string(); r.done(); FullStorage.mkdir(path); return w.bytes(); }
        case OP_RENAME: { String from=r.string(),to=r.string(); int replace=r.u8(); r.done(); FullStorage.rename(from,to,replace==1); return w.bytes(); }
        case OP_REMOVE: { String path=r.string(); int recursive=r.u8(); r.done(); FullStorage.remove(path,recursive==1); return w.bytes(); }
        default: return null;
        }
    }

    private void requireWritable() throws IOException {
        if(!context.getSharedPreferences("savlink",Context.MODE_PRIVATE).getBoolean("allow_write",false))
            throw new IOException("This share is read-only; enable changes on the phone first");
    }

    // The top level only lists the shared folders: nothing there may be created, moved or removed.
    private static void requireInsideFolder(String path) throws IOException {
        if(parent(path.replace('\\','/').replaceAll("^/+|/+$","")).isEmpty())
            throw new IOException("Access denied: change files inside a shared folder");
    }

    private ParcelFileDescriptor needHandle(SessionState session,long h) throws IOException {
        ParcelFileDescriptor fd=session.handles.get(h); if(fd==null) throw new IOException("Unknown or closed file handle"); return fd;
    }

    private static byte[] readDescriptorAt(ParcelFileDescriptor fd,long offset,int length) throws IOException, ErrnoException {
        byte[] result=new byte[length];
        java.nio.ByteBuffer buffer=java.nio.ByteBuffer.wrap(result);
        int total=0;
        while(total<length) {
            int n=Os.pread(fd.getFileDescriptor(),buffer,offset+total);
            if(n<=0) break;
            total+=n;
        }
        return total==length?result:Arrays.copyOf(result,total);
    }

    // SAF providers may expose documents through pipes rather than seekable file descriptors.
    // Reopen a stream for each READ and advance it to the requested offset without requiring seek().
    private byte[] readDocumentAt(Uri doc,long offset,int length) throws IOException {
        try(InputStream in=resolver.openInputStream(doc)) {
            if(in==null) throw new IOException("Storage provider returned no input stream for document");
            byte[] discard=new byte[8192];
            long remaining=offset;
            while(remaining>0) {
                long skipped=in.skip(remaining);
                if(skipped>0) { remaining-=skipped; continue; }
                int n=in.read(discard,0,(int)Math.min(discard.length,remaining));
                if(n<0) return new byte[0];
                if(n==0) {
                    int one=in.read();
                    if(one<0) return new byte[0];
                    remaining--;
                } else remaining-=n;
            }
            byte[] result=new byte[length];
            int total=0;
            while(total<length) {
                int n=in.read(result,total,length-total);
                if(n<0) break;
                if(n==0) {
                    int one=in.read();
                    if(one<0) break;
                    result[total++]=(byte)one;
                } else total+=n;
            }
            return total==length?result:Arrays.copyOf(result,total);
        }
    }

    private void deleteTree(Uri dir) throws Exception {
        for(Child c:listChildren(dir)) {
            if(c.directory) deleteTree(c.uri);
            if(!DocumentsContract.deleteDocument(resolver,c.uri)) throw new IOException("Could not remove "+c.name);
        }
    }

    synchronized void updateTrees(List<Uri> selectedTrees) {
        trees=buildRoots(selectedTrees);
        clearPathCache();
        status.update("Shared folders updated ("+trees.size()+"). Refresh the SavLink drive in Windows Explorer.");
    }

    private List<TreeRoot> buildRoots(List<Uri> selectedTrees) {
        ArrayList<TreeRoot> result=new ArrayList<>();
        HashSet<String> names=new HashSet<>();
        if(selectedTrees==null) return result;
        for(Uri selected:selectedTrees) {
            if(selected==null) continue;
            String id=DocumentsContract.getTreeDocumentId(selected);
            Uri document=DocumentsContract.buildDocumentUriUsingTree(selected,id);
            String name=null;
            try(Cursor c=resolver.query(document,new String[]{DocumentsContract.Document.COLUMN_DISPLAY_NAME},null,null,null)) {
                if(c!=null&&c.moveToFirst()) name=c.getString(0);
            } catch(Exception ignored) {}
            if(name==null||name.trim().isEmpty()) name=id;
            name=name.replace('/','_').replace('\\','_').trim();
            String base=name; int suffix=2;
            while(names.contains(name.toLowerCase(Locale.ROOT))) name=base+" ("+(suffix++)+")";
            names.add(name.toLowerCase(Locale.ROOT));
            result.add(new TreeRoot(name,selected,document));
        }
        return Collections.unmodifiableList(result);
    }

    private List<Child> listRootChildren() {
        ArrayList<Child> result=new ArrayList<>();
        for(TreeRoot root:trees) result.add(new Child(root.name,true,0,0,root.document));
        return result;
    }

    private TreeRoot rootForPath(String relative) throws FileNotFoundException {
        int slash=relative.indexOf('/');
        String name=slash<0?relative:relative.substring(0,slash);
        for(TreeRoot root:trees) if(root.name.equalsIgnoreCase(name)) return root;
        throw new FileNotFoundException("Shared folder not found: "+name);
    }

    private static final class PathCacheEntry {
        final Uri document; final long expiresAt;
        PathCacheEntry(Uri d,long e){document=d;expiresAt=e;}
    }

    private void clearPathCache() {
        synchronized(pathCacheLock) { pathCache.clear(); }
    }

    private Uri cachedPath(String path) {
        String key=path.toLowerCase(Locale.ROOT);
        long now=System.currentTimeMillis();
        synchronized(pathCacheLock) {
            PathCacheEntry entry=pathCache.get(key);
            if(entry==null) return null;
            if(entry.expiresAt<=now) { pathCache.remove(key); return null; }
            return entry.document;
        }
    }

    private void cachePath(String path,Uri document) {
        String key=path.toLowerCase(Locale.ROOT);
        synchronized(pathCacheLock) {
            pathCache.put(key,new PathCacheEntry(document,System.currentTimeMillis()+PATH_CACHE_TTL_MS));
            while(pathCache.size()>PATH_CACHE_LIMIT)
                pathCache.remove(pathCache.entrySet().iterator().next().getKey());
        }
    }

    private Uri resolve(String path) throws Exception {
        if(path==null||path.indexOf('\0')>=0) throw new IOException("Invalid relative path");
        String relative=path.replace('\\','/');
        while(relative.startsWith("/")) relative=relative.substring(1);
        while(relative.endsWith("/")&&!relative.isEmpty()) relative=relative.substring(0,relative.length()-1);
        if(relative.isEmpty()||relative.equals(".")) {
            if(trees.isEmpty()) throw new FileNotFoundException("No folders are currently shared");
            return trees.get(0).document;
        }
        Uri cached=cachedPath(relative);
        if(cached!=null) return cached;
        String[] parts=relative.split("/");
        TreeRoot selected=rootForPath(relative);
        Uri current=selected.document;
        for(int i=1;i<parts.length;i++) {
            String part=parts[i];
            if(part.isEmpty()||part.equals(".")||part.equals("..")||part.indexOf(':')>=0)
                throw new IOException("Unsafe path component");
            Uri found=null;
            List<Child> children=listChildren(current);
            for(Child c:children) if(c.name.equals(part)) { found=c.uri; break; }
            if(found==null) for(Child c:children) if(c.name.equalsIgnoreCase(part)) { found=c.uri; break; }
            if(found==null) throw new FileNotFoundException("Path not found: "+relative);
            current=found;
        }
        cachePath(relative,current);
        return current;
    }

    private Uri treeFor(Uri document) throws IOException {
        List<String> segments=document.getPathSegments();
        String treeId=null;
        for(int i=0;i+1<segments.size();i++)
            if("tree".equals(segments.get(i))) { treeId=segments.get(i+1); break; }
        for(TreeRoot root:trees)
            if(root.treeUri.getAuthority().equals(document.getAuthority()) &&
                DocumentsContract.getTreeDocumentId(root.treeUri).equals(treeId)) return root.treeUri;
        throw new IOException("Document does not belong to a currently shared folder");
    }

    private List<Child> listChildren(Uri parent) throws Exception {
        Uri selectedTree=treeFor(parent);
        String id=DocumentsContract.getDocumentId(parent);
        Uri children=DocumentsContract.buildChildDocumentsUriUsingTree(selectedTree,id);
        String[] cols={DocumentsContract.Document.COLUMN_DOCUMENT_ID,DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            DocumentsContract.Document.COLUMN_MIME_TYPE,DocumentsContract.Document.COLUMN_SIZE,
            DocumentsContract.Document.COLUMN_LAST_MODIFIED,DocumentsContract.Document.COLUMN_FLAGS};
        ArrayList<Child> out=new ArrayList<>();
        StringBuilder diagnostics=new StringBuilder();
        try(Cursor c=resolver.query(children,cols,null,null,null)) {
            if(c==null) throw new IOException("Storage provider returned no directory listing");
            int idCol=c.getColumnIndexOrThrow(DocumentsContract.Document.COLUMN_DOCUMENT_ID);
            int nameCol=c.getColumnIndexOrThrow(DocumentsContract.Document.COLUMN_DISPLAY_NAME);
            int mimeCol=c.getColumnIndexOrThrow(DocumentsContract.Document.COLUMN_MIME_TYPE);
            int sizeCol=c.getColumnIndex(DocumentsContract.Document.COLUMN_SIZE);
            int modifiedCol=c.getColumnIndex(DocumentsContract.Document.COLUMN_LAST_MODIFIED);
            int flagsCol=c.getColumnIndex(DocumentsContract.Document.COLUMN_FLAGS);
            while(c.moveToNext()) {
                String docId=c.getString(idCol), name=c.getString(nameCol), mime=mimeCol<0?null:c.getString(mimeCol);
                long size=sizeCol<0||c.isNull(sizeCol)?0:c.getLong(sizeCol);
                long modified=modifiedCol<0||c.isNull(modifiedCol)?0:c.getLong(modifiedCol);
                long flags=flagsCol<0||c.isNull(flagsCol)?0:c.getLong(flagsCol);
                boolean directory=isDirectory(mime,flags);
                if(diagnostics.length()<500 && !DocumentsContract.Document.MIME_TYPE_DIR.equals(mime)) {
                    if(diagnostics.length()>0) diagnostics.append("; ");
                    diagnostics.append(name).append(" [mime=").append(mime).append(", flags=").append(flags).append("]");
                }
                Uri uri=DocumentsContract.buildDocumentUriUsingTree(selectedTree,docId);
                out.add(new Child(name,directory,size,modified,uri));
            }
        }
        out.sort((a,b)->a.name.compareTo(b.name));
        if(out.stream().noneMatch(c->c.directory) && diagnostics.length()>0)
            Log.w("SavLinkShare","No directories detected. Non-directory MIME/flags samples: "+diagnostics);
        return out;
    }

    private static boolean isDirectory(String mime,long flags) {
        if(DocumentsContract.Document.MIME_TYPE_DIR.equals(mime)) return true;
        long directoryFlags=DocumentsContract.Document.FLAG_DIR_SUPPORTS_CREATE;
        return (flags & directoryFlags)!=0;
    }

    private Meta metadata(Uri doc) throws Exception {
        String[] cols={DocumentsContract.Document.COLUMN_MIME_TYPE,DocumentsContract.Document.COLUMN_SIZE,
            DocumentsContract.Document.COLUMN_LAST_MODIFIED,DocumentsContract.Document.COLUMN_FLAGS};
        try(Cursor c=resolver.query(doc,cols,null,null,null)) {
            if(c==null||!c.moveToFirst()) throw new FileNotFoundException("Document metadata unavailable");
            String mime=c.getString(c.getColumnIndexOrThrow(DocumentsContract.Document.COLUMN_MIME_TYPE));
            int flagsCol=c.getColumnIndex(DocumentsContract.Document.COLUMN_FLAGS);
            long flags=flagsCol<0||c.isNull(flagsCol)?0:c.getLong(flagsCol);
            int sizeCol=c.getColumnIndex(DocumentsContract.Document.COLUMN_SIZE);
            int modifiedCol=c.getColumnIndex(DocumentsContract.Document.COLUMN_LAST_MODIFIED);
            long size=sizeCol<0||c.isNull(sizeCol)?0:c.getLong(sizeCol);
            long modified=modifiedCol<0||c.isNull(modifiedCol)?0:c.getLong(modifiedCol);
            return new Meta(isDirectory(mime,flags),size,modified*1000000L);
        }
    }
    private static String parent(String p) { int i=p.lastIndexOf('/'); if(i<0)i=p.lastIndexOf('\\'); return i<0?"":p.substring(0,i); }
    private static String leaf(String p) { int i=Math.max(p.lastIndexOf('/'),p.lastIndexOf('\\')); String s=p.substring(i+1); if(s.isEmpty()||s.equals(".")||s.equals("..")) throw new IllegalArgumentException("Invalid name"); return s; }

    private static void writeFrame(DataOutputStream out,int op,int flags,long request,byte[] p) throws IOException {
        out.write(new byte[]{'S','V','L','K'}); out.writeShort(1); out.writeShort(op); out.writeShort(flags); out.writeShort(0);
        out.writeLong(request); out.writeInt(p.length); out.write(p); out.flush();
    }
    private static int u16(byte[] b,int o){return ((b[o]&255)<<8)|(b[o+1]&255);}
    private static long u32(byte[] b,int o){return ((long)(b[o]&255)<<24)|((long)(b[o+1]&255)<<16)|((long)(b[o+2]&255)<<8)|(b[o+3]&255L);}
    private static long u64(byte[] b,int o){long v=0;for(int i=0;i<8;i++)v=(v<<8)|(b[o+i]&255L);return v;}

    private static final class TreeRoot {
        final String name; final Uri treeUri,document;
        TreeRoot(String n,Uri t,Uri d){name=n;treeUri=t;document=d;}
    }
    private static final class Child {
        final String name; final boolean directory; final long size,modified; final Uri uri;
        Child(String n,boolean d,long s,long m,Uri u){name=n;directory=d;size=s;modified=m;uri=u;}
    }
    private static final class Meta { final boolean directory; final long size,modifiedNs; Meta(boolean d,long s,long m){directory=d;size=s;modifiedNs=m;} }

    private static final class Reader {
        final byte[] b; int p=0; Reader(byte[] b){this.b=b;}
        int u8() throws IOException {need(1);return b[p++]&255;}
        long u32() throws IOException {need(4);long v=SavLinkShareServer.u32(b,p);p+=4;return v;}
        long u64() throws IOException {need(8);long v=SavLinkShareServer.u64(b,p);p+=8;return v;}
        String string() throws IOException {int n=(u8()<<8)|u8();if(n>4096)throw new IOException("String too long");need(n);String s=new String(b,p,n,StandardCharsets.UTF_8);p+=n;return s;}
        byte[] raw(int n) throws IOException {need(n);byte[] x=Arrays.copyOfRange(b,p,p+n);p+=n;return x;}
        void done() throws IOException {if(p!=b.length)throw new IOException("Trailing request bytes");}
        void need(int n) throws IOException {if(n<0||p+n>b.length)throw new EOFException("Truncated filesystem request");}
    }
    private static final class Writer {
        final ByteArrayOutputStream b=new ByteArrayOutputStream(); final DataOutputStream d=new DataOutputStream(b);
        void u8(int v)throws IOException{d.writeByte(v);} void u32(long v)throws IOException{d.writeInt((int)v);}
        void u64(long v)throws IOException{d.writeLong(v);}
        void string16(String s)throws IOException{byte[] x=s.getBytes(StandardCharsets.UTF_8);if(x.length>65535)throw new IOException("Name too long");d.writeShort(x.length);d.write(x);}
        byte[] bytes()throws IOException{d.flush();return b.toByteArray();}
    }
}
