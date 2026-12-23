package pro.igla.vpn;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;
import android.util.Log;
import org.json.JSONArray;
import org.json.JSONObject;
import java.util.*;

/** Server state only. Fresh schema; legacy preferences are deliberately not imported.
 * One transaction covers profile changes, source membership, history and scan state.
 */
final class ServerDatabase extends SQLiteOpenHelper {
    private static final String PROFILES="profiles", BACKUP="scan_backup";
    private final Map<String,String> snapshots=new HashMap<>();
    private static ServerDatabase instance;
    static synchronized ServerDatabase get(Context context){if(instance==null)instance=new ServerDatabase(context);return instance;}
    private ServerDatabase(Context context){super(context.getApplicationContext(),"igla_servers.db",null,1);setWriteAheadLoggingEnabled(true);}
    @Override public void onConfigure(SQLiteDatabase db){db.setForeignKeyConstraintsEnabled(true);}
    @Override public void onCreate(SQLiteDatabase db){
        db.execSQL("CREATE TABLE state (key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL)");
        db.execSQL("CREATE TABLE profile_rows (kind TEXT NOT NULL, identity TEXT NOT NULL, position INTEGER NOT NULL, raw TEXT NOT NULL, name TEXT NOT NULL, protocol TEXT NOT NULL, PRIMARY KEY(kind,identity))");
        db.execSQL("CREATE INDEX profile_position ON profile_rows(kind,position)");
        db.execSQL("CREATE INDEX profile_protocol ON profile_rows(kind,protocol,position)");
        db.execSQL("CREATE INDEX profile_name ON profile_rows(kind,name COLLATE NOCASE,position)");
        db.execSQL("CREATE TABLE sources (id TEXT PRIMARY KEY NOT NULL, position INTEGER NOT NULL, name_key TEXT NOT NULL UNIQUE, metadata TEXT NOT NULL)");
        db.execSQL("CREATE TABLE source_members (source_id TEXT NOT NULL REFERENCES sources(id) ON DELETE CASCADE, identity TEXT NOT NULL, current_member INTEGER NOT NULL, PRIMARY KEY(source_id,identity))");
        db.execSQL("CREATE INDEX source_member_lookup ON source_members(identity,source_id,current_member)");
    }
    @Override public void onUpgrade(SQLiteDatabase db,int oldVersion,int newVersion){throw new IllegalStateException("Unsupported server database version");}
    private static boolean profileKey(String key){return PROFILES.equals(key)||BACKUP.equals(key);}
    private static boolean sourceKey(String key){return SubscriptionSources.KEY.equals(key);}
    synchronized String getString(String key,String fallback){
        if(profileKey(key)||sourceKey(key)){
            if(snapshots.containsKey(key)){String v=snapshots.get(key);return v==null?fallback:v;}
            String value=profileKey(key)?readProfiles(key):readSources();
            snapshots.put(key,value);return value==null?fallback:value;
        }
        try(Cursor c=getReadableDatabase().query("state",new String[]{"value"},"key=?",new String[]{key},null,null,null)){
            return c.moveToFirst()?c.getString(0):fallback;
        }
    }
    private String readProfiles(String key){
        StringBuilder out=new StringBuilder();
        try(Cursor c=getReadableDatabase().query("profile_rows",new String[]{"raw"},"kind=?",new String[]{key},null,null,"position")){
            while(c.moveToNext())out.append(c.getString(0)).append('\n');
        }
        return out.length()==0?null:out.toString();
    }
    private String readSources(){
        JSONArray all=new JSONArray();
        try(Cursor c=getReadableDatabase().query("sources",new String[]{"id","metadata"},null,null,null,null,"position")){
            while(c.moveToNext()){
                String id=c.getString(0);
                JSONObject row=new JSONObject(c.getString(1));
                JSONArray seen=new JSONArray(),members=new JSONArray();
                try(Cursor m=getReadableDatabase().query("source_members",new String[]{"identity","current_member"},"source_id=?",new String[]{id},null,null,"rowid")){
                    while(m.moveToNext()){seen.put(m.getString(0));if(m.getInt(1)!=0)members.put(m.getString(0));}
                }
                row.put("seen",seen).put("members",members);all.put(row);
            }
        }catch(org.json.JSONException invalid){throw new IllegalStateException("Invalid source database",invalid);}
        return all.toString();
    }
    boolean contains(String key){return getString(key,null)!=null;}
    int getInt(String key,int fallback){String v=getString(key,null);return v==null?fallback:Integer.parseInt(v);}
    boolean getBoolean(String key,boolean fallback){String v=getString(key,null);return v==null?fallback:Boolean.parseBoolean(v);}
    Set<String> getStringSet(String key,Set<String> fallback){
        String v=getString(key,null);if(v==null)return new LinkedHashSet<>(fallback);
        try{JSONArray a=new JSONArray(v);Set<String> result=new LinkedHashSet<>();for(int i=0;i<a.length();i++)result.add(a.getString(i));return result;}
        catch(org.json.JSONException invalid){throw new IllegalStateException("Invalid server state",invalid);}
    }
    synchronized Map<String,String> getAll(){
        Map<String,String> result=new HashMap<>();
        try(Cursor c=getReadableDatabase().query("state",new String[]{"key","value"},null,null,null,null,null)){
            while(c.moveToNext())result.put(c.getString(0),c.getString(1));
        }
        for(String key:new String[]{PROFILES,BACKUP,SubscriptionSources.KEY}){
            String v=getString(key,null);if(v!=null)result.put(key,v);
        }
        return result;
    }
    Editor edit(){return new Editor();}
    final class Editor {
        private final Map<String,String> changes=new LinkedHashMap<>();
        Editor putString(String key,String value){changes.put(key,value);return this;}
        Editor putInt(String key,int value){return putString(key,Integer.toString(value));}
        Editor putBoolean(String key,boolean value){return putString(key,Boolean.toString(value));}
        Editor putStringSet(String key,Set<String> value){return putString(key,value==null?null:new JSONArray(value).toString());}
        Editor remove(String key){return putString(key,null);}
        boolean commit(){return write(changes);}
        void apply(){if(!commit())Log.e("IglaStorage","Server state write failed");}
    }
    private synchronized boolean write(Map<String,String> changes){
        SQLiteDatabase db;
        try{db=getWritableDatabase();db.beginTransaction();}
        catch(RuntimeException e){return false;}
        boolean successful=false;
        try{
            for(Map.Entry<String,String> e:changes.entrySet()){
                String key=e.getKey(),value=e.getValue();
                if(profileKey(key))writeProfiles(db,key,value);
                else if(sourceKey(key))writeSources(db,value);
                else if(value==null)db.delete("state","key=?",new String[]{key});
                else{ContentValues row=new ContentValues();row.put("key",key);row.put("value",value);db.insertWithOnConflict("state",null,row,SQLiteDatabase.CONFLICT_REPLACE);}
            }
            db.setTransactionSuccessful();successful=true;
        }catch(Exception e){Log.e("IglaStorage","Server transaction rejected");}
        finally{try{db.endTransaction();}catch(RuntimeException failed){successful=false;}}
        if(successful)for(Map.Entry<String,String> e:changes.entrySet())if(profileKey(e.getKey())||sourceKey(e.getKey()))snapshots.put(e.getKey(),e.getValue());
        return successful;
    }
    private static void writeProfiles(SQLiteDatabase db,String kind,String raw){
        if(raw==null||raw.isEmpty()){db.delete("profile_rows","kind=?",new String[]{kind});return;}
        Map<String,String> before=new HashMap<>();Map<String,Integer> positions=new HashMap<>();
        try(Cursor c=db.query("profile_rows",new String[]{"identity","raw","position"},"kind=?",new String[]{kind},null,null,null)){
            while(c.moveToNext()){before.put(c.getString(0),c.getString(1));positions.put(c.getString(0),c.getInt(2));}
        }
        int pos=0;
        for(String line:raw.split("\\n")){
            if(line.isEmpty())continue;
            Profile p=Profile.parse(line);String id=ProfileList.identity(p);
            String old=before.remove(id);Integer oldPos=positions.remove(id);
            if(!line.equals(old)||oldPos==null||oldPos!=pos){
                ContentValues row=new ContentValues();row.put("kind",kind);row.put("identity",id);row.put("position",pos);row.put("raw",line);
                row.put("name",ProfileList.displayName(p));row.put("protocol",p.protocol);
                if(db.insertWithOnConflict("profile_rows",null,row,SQLiteDatabase.CONFLICT_REPLACE)<0)throw new IllegalStateException("Profile write failed");
            }
            pos++;
        }
        for(String id:before.keySet())db.delete("profile_rows","kind=? AND identity=?",new String[]{kind,id});
    }
    private static void writeSources(SQLiteDatabase db,String raw)throws Exception{
        List<SubscriptionSources.Entry> entries=SubscriptionSources.read(raw==null?"[]":raw);
        db.delete("sources",null,null);
        int pos=0;
        for(SubscriptionSources.Entry e:entries){
            JSONObject meta=e.serialize();meta.remove("seen");meta.remove("members");
            ContentValues source=new ContentValues();source.put("id",e.id);source.put("position",pos++);source.put("name_key",ProfileList.groupKey(e.title));source.put("metadata",meta.toString());
            db.insertOrThrow("sources",null,source);
            for(String id:e.seen){
                ContentValues member=new ContentValues();member.put("source_id",e.id);member.put("identity",id);member.put("current_member",e.members.contains(id)?1:0);
                db.insertOrThrow("source_members",null,member);
            }
        }
    }
}
