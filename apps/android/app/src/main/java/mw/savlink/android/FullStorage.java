package mw.savlink.android;

import android.content.Context;
import android.os.Build;
import android.os.Environment;
import java.io.*;
import java.nio.file.*;

/** Whole shared storage, used only when the person switches it on and Android grants "All files access". */
final class FullStorage {
    static boolean enabled(Context c) {
        return Build.VERSION.SDK_INT>=30 && Environment.isExternalStorageManager()
            && c.getSharedPreferences("savlink",Context.MODE_PRIVATE).getBoolean("full_storage",false);
    }

    static File resolve(String path) throws IOException {
        File root=Environment.getExternalStorageDirectory().getCanonicalFile();
        String clean=path.replace('\\','/').replaceAll("^/+|/+$","");
        if(clean.isEmpty())return root;
        for(String part:clean.split("/"))
            if(part.isEmpty()||part.equals(".")||part.equals(".."))throw new IOException("Access denied: invalid path");
        File file=new File(root,clean).getCanonicalFile();
        if(!file.getPath().startsWith(root.getPath()+File.separator))throw new IOException("Access denied: outside shared storage");
        return file;
    }

    static File existing(String path) throws IOException {
        File file=resolve(path);
        if(!file.exists())throw new FileNotFoundException("File not found: "+path);
        return file;
    }

    private static File belowRoot(String path) throws IOException {
        File file=resolve(path);
        if(file.equals(resolve("")))throw new IOException("Access denied: the storage root cannot be changed");
        return file;
    }

    static void mkdir(String path) throws IOException {
        if(!belowRoot(path).mkdir())throw new IOException("Could not create directory");
    }

    static void rename(String from,String to,boolean replace) throws IOException {
        File source=belowRoot(from), target=belowRoot(to);
        if(!source.exists())throw new FileNotFoundException("File not found: "+from);
        boolean same=source.getPath().equalsIgnoreCase(target.getPath());
        if(!same && target.exists() && !replace)throw new IOException("Destination already exists");
        if(same || !replace) {
            if(!source.renameTo(target))throw new IOException("Could not rename");
        } else Files.move(source.toPath(),target.toPath(),StandardCopyOption.REPLACE_EXISTING);
    }

    static void remove(String path,boolean recursive) throws IOException {
        File file=belowRoot(path);
        if(!file.exists())throw new FileNotFoundException("File not found: "+path);
        if(recursive)deleteTree(file);
        else if(!file.delete())throw new IOException(file.isDirectory()?"Directory is not empty":"Could not delete");
    }

    private static void deleteTree(File file) throws IOException {
        if(!Files.isSymbolicLink(file.toPath())) {
            File[] children=file.listFiles();
            if(children!=null)for(File child:children)deleteTree(child);
        }
        if(!file.delete())throw new IOException("Could not delete "+file.getName());
    }
}
