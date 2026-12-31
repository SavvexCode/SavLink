package mw.savlink.android;

import android.app.Activity;
import android.content.ClipData;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.provider.DocumentsContract;
import android.provider.DocumentsContract.Document;
import android.text.format.Formatter;
import android.view.View;
import android.view.ViewGroup;
import android.widget.*;
import java.io.*;
import java.util.*;

/** Full-screen browser for a trusted PC. Tapping a file opens it in the phone's own apps. */
public final class BrowserActivity extends Activity {
    private static final int SAVE=1;
    private static final class Item {
        String id,name,type; long size; boolean folder;
    }
    private final ArrayDeque<String> back=new ArrayDeque<>();
    private final List<Item> items=new ArrayList<>();
    private String current, pcName, authority;
    private TextView title, message;
    private ArrayAdapter<Item> adapter;
    private Item saving;
    private int request;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        authority=SavLinkDocumentsProvider.authority(this);
        pcName=getIntent().getStringExtra("name");
        current=getIntent().getStringExtra("id")+":";
        int pad=Math.round(16*getResources().getDisplayMetrics().density);
        LinearLayout root=new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(0xff101714);
        root.setFitsSystemWindows(true);
        title=new TextView(this); title.setTextSize(19); title.setTextColor(0xffc8d9cf); title.setPadding(pad,pad,pad,pad/2);
        message=new TextView(this); message.setTextColor(0xff91a69a); message.setPadding(pad,0,pad,pad/2);
        ListView list=new ListView(this);
        adapter=new ArrayAdapter<Item>(this,android.R.layout.simple_list_item_2,android.R.id.text1,items) {
            @Override public View getView(int position,View view,ViewGroup parent) {
                View row=super.getView(position,view,parent);
                Item item=items.get(position);
                TextView first=row.findViewById(android.R.id.text1), second=row.findViewById(android.R.id.text2);
                first.setText((item.folder?"\uD83D\uDCC1  ":"\uD83D\uDCC4  ")+item.name);
                first.setTextColor(0xffc8d9cf);
                second.setText(item.folder?"Folder":Formatter.formatFileSize(BrowserActivity.this,item.size));
                second.setTextColor(0xff91a69a);
                return row;
            }
        };
        list.setAdapter(adapter);
        list.setOnItemClickListener((p,v,position,id)->{
            Item item=items.get(position);
            if(item.folder) { back.push(current); current=item.id; load(); }
            else open(item);
        });
        list.setOnItemLongClickListener((p,v,position,id)->{
            Item item=items.get(position);
            if(item.folder)return false;
            saving=item;
            Intent save=new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                .setType(item.type).putExtra(Intent.EXTRA_TITLE,item.name);
            startActivityForResult(save,SAVE);
            return true;
        });
        root.addView(title); root.addView(message);
        root.addView(list,new LinearLayout.LayoutParams(-1,0,1));
        setContentView(root);
        load();
    }

    private void load() {
        final String folder=current;
        final int mine=++request;
        String path=folder.substring(folder.indexOf(':')+1);
        title.setText(pcName+(path.isEmpty()?"":"  /  "+path));
        message.setText("Loading\u2026");
        items.clear(); adapter.notifyDataSetChanged();
        new Thread(()->{
            List<Item> found=new ArrayList<>();
            String error=null;
            try(Cursor c=getContentResolver().query(DocumentsContract.buildChildDocumentsUri(authority,folder),null,null,null,null)) {
                if(c==null)error="Could not reach "+pcName+". Check that it is sharing, then go back and try again.";
                else while(c.moveToNext()) {
                    Item item=new Item();
                    item.id=c.getString(c.getColumnIndexOrThrow(Document.COLUMN_DOCUMENT_ID));
                    item.name=c.getString(c.getColumnIndexOrThrow(Document.COLUMN_DISPLAY_NAME));
                    item.type=c.getString(c.getColumnIndexOrThrow(Document.COLUMN_MIME_TYPE));
                    item.size=c.getLong(c.getColumnIndexOrThrow(Document.COLUMN_SIZE));
                    item.folder=Document.MIME_TYPE_DIR.equals(item.type);
                    found.add(item);
                }
            } catch(Exception e) { error=e.getMessage(); }
            found.sort((a,b)->a.folder==b.folder?a.name.compareToIgnoreCase(b.name):(a.folder?-1:1));
            final String problem=error;
            runOnUiThread(()->{
                if(mine!=request)return;
                items.addAll(found); adapter.notifyDataSetChanged();
                message.setText(problem!=null?problem:found.isEmpty()?"This folder is empty":"Tap to open. Hold a file to save it to your phone.");
            });
        },"SavLink-Browser").start();
    }

    private void open(Item item) {
        Uri uri=DocumentsContract.buildDocumentUri(authority,item.id);
        Intent view=new Intent(Intent.ACTION_VIEW).setDataAndType(uri,item.type)
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        view.setClipData(ClipData.newRawUri(item.name,uri));
        try { startActivity(Intent.createChooser(view,"Open "+item.name).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)); }
        catch(Exception e) { Toast.makeText(this,"No app can open this file",Toast.LENGTH_LONG).show(); }
    }

    @Override protected void onActivityResult(int code,int result,Intent data) {
        super.onActivityResult(code,result,data);
        if(code!=SAVE||result!=RESULT_OK||data==null||saving==null)return;
        final Uri source=DocumentsContract.buildDocumentUri(authority,saving.id), target=data.getData();
        Toast.makeText(this,"Saving\u2026",Toast.LENGTH_SHORT).show();
        new Thread(()->{
            String done="Saved to phone";
            try(InputStream in=getContentResolver().openInputStream(source);
                OutputStream out=getContentResolver().openOutputStream(target)) {
                byte[] buffer=new byte[262144];
                int n;
                while((n=in.read(buffer))>0)out.write(buffer,0,n);
            } catch(Exception e) {
                done="Save failed: "+e.getMessage();
                try{DocumentsContract.deleteDocument(getContentResolver(),target);}catch(Exception ignored){}
            }
            final String text=done;
            runOnUiThread(()->Toast.makeText(getApplicationContext(),text,Toast.LENGTH_LONG).show());
        },"SavLink-Save").start();
    }

    @Override public void onBackPressed() {
        if(back.isEmpty()) super.onBackPressed();
        else { current=back.pop(); load(); }
    }
}
