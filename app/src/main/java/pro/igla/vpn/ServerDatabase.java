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
        db.execSQL("CREATE TABLE profile_rows (kind TEXT NOT NULL, identity TEXT NOT NULL, position INTEGER NOT NULL, raw TEXT NOT NULL, name TEXT NOT NULL, endpoint TEXT NOT NULL, connection_label TEXT NOT NULL, protocol TEXT NOT NULL, name_key TEXT NOT NULL, endpoint_key TEXT NOT NULL, search_name TEXT NOT NULL, search_connection TEXT NOT NULL, search_endpoint TEXT NOT NULL, PRIMARY KEY(kind,identity))");
        db.execSQL("CREATE INDEX profile_position ON profile_rows(kind,position)");
        db.execSQL("CREATE INDEX profile_protocol ON profile_rows(kind,protocol,position)");
        db.execSQL("CREATE INDEX profile_name ON profile_rows(kind,name_key,position)");
        db.execSQL("CREATE INDEX profile_endpoint ON profile_rows(kind,endpoint_key,position)");
        // FTS5/trigram is optional across Android SQLite builds. Exact substring
        // queries below always work without this index.
        try{
            db.execSQL("CREATE VIRTUAL TABLE profile_fts USING fts5(search_name,search_connection,search_endpoint,protocol,tokenize='trigram')");
            db.execSQL("CREATE TRIGGER profile_fts_insert AFTER INSERT ON profile_rows WHEN new.kind='profiles' BEGIN INSERT INTO profile_fts(rowid,search_name,search_connection,search_endpoint,protocol) VALUES(new.rowid,new.search_name,new.search_connection,new.search_endpoint,new.protocol); END");
            db.execSQL("CREATE TRIGGER profile_fts_delete AFTER DELETE ON profile_rows WHEN old.kind='profiles' BEGIN DELETE FROM profile_fts WHERE rowid=old.rowid; END");
            db.execSQL("CREATE TRIGGER profile_fts_update AFTER UPDATE OF search_name,search_connection,search_endpoint,protocol ON profile_rows WHEN old.kind='profiles' BEGIN DELETE FROM profile_fts WHERE rowid=old.rowid; INSERT INTO profile_fts(rowid,search_name,search_connection,search_endpoint,protocol) VALUES(new.rowid,new.search_name,new.search_connection,new.search_endpoint,new.protocol); END");
        }catch(android.database.sqlite.SQLiteException unavailable){
            db.execSQL("DROP TRIGGER IF EXISTS profile_fts_insert");db.execSQL("DROP TRIGGER IF EXISTS profile_fts_delete");db.execSQL("DROP TRIGGER IF EXISTS profile_fts_update");
            db.execSQL("DROP TABLE IF EXISTS profile_fts");
        }
        db.execSQL("CREATE TABLE sources (id TEXT PRIMARY KEY NOT NULL, position INTEGER NOT NULL, name_key TEXT NOT NULL UNIQUE, metadata TEXT NOT NULL)");
        db.execSQL("CREATE TABLE source_members (source_id TEXT NOT NULL REFERENCES sources(id) ON DELETE CASCADE, identity TEXT NOT NULL, current_member INTEGER NOT NULL, PRIMARY KEY(source_id,identity))");
        db.execSQL("CREATE INDEX source_member_lookup ON source_members(identity,source_id,current_member)");
        db.execSQL("CREATE INDEX source_current_members ON source_members(source_id,current_member,identity)");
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
    private Boolean ftsAvailable;
    private boolean hasFts(SQLiteDatabase db){
        if(ftsAvailable==null)try(Cursor c=db.rawQuery("SELECT 1 FROM sqlite_master WHERE type='table' AND name='profile_fts'",null)){ftsAvailable=c.moveToFirst();}
        return ftsAvailable;
    }
    synchronized List<Integer> search(List<Profile> profiles,String source,String category,boolean byIp,String protocols,String query){
        try{
            SQLiteDatabase db=getReadableDatabase();
            boolean useFts=query.matches("[\\p{L}\\p{N}]{3,}")&&hasFts(db);
            try{return search(db,profiles,source,category,byIp,protocols,query,useFts);}
            catch(android.database.sqlite.SQLiteException failure){if(!useFts)throw failure;return search(db,profiles,source,category,byIp,protocols,query,false);}
        }catch(RuntimeException failure){return null;} // Preserve the old exact matcher if the store is unavailable.
    }
    private List<Integer> search(SQLiteDatabase db,List<Profile> profiles,String source,String category,boolean byIp,String protocols,String query,boolean useFts){
        StringBuilder sql=new StringBuilder("SELECT p.position,p.identity FROM profile_rows p WHERE p.kind='profiles'");
        List<String> args=new ArrayList<>();
        sql.append(" AND EXISTS(SELECT 1 FROM source_members m JOIN sources s ON s.id=m.source_id WHERE m.current_member=1 AND m.identity=p.identity");
        if(!source.isEmpty()){sql.append(" AND m.source_id=?");args.add(source);}
        sql.append(")");
        if(!category.isEmpty()){sql.append(byIp?" AND p.endpoint_key=?":" AND p.name_key=?");args.add(category);}
        Set<String> selected=ServerFilters.values(protocols);
        if(!selected.isEmpty()){
            if(selected.contains("hysteria2"))selected.add("hy2");
            sql.append(" AND p.protocol IN (");
            boolean first=true;for(String protocol:selected){if(!first)sql.append(',');sql.append('?');args.add(protocol.toLowerCase(Locale.ROOT));first=false;}sql.append(')');
        }
        if(!query.isEmpty()){
            if(useFts){sql.append(" AND p.rowid IN (SELECT rowid FROM profile_fts WHERE profile_fts MATCH ?)");args.add("\""+query+"\"");}
            sql.append(" AND (instr(p.search_name,?)>0 OR instr(p.search_connection,?)>0 OR instr(p.search_endpoint,?)>0 OR instr(p.protocol,?)>0)");
            for(int i=0;i<4;i++)args.add(query);
        }
        sql.append(" ORDER BY p.position");
        List<Integer> indices=new ArrayList<>();
        try(Cursor c=db.rawQuery(sql.toString(),args.toArray(new String[0]))){
            while(c.moveToNext()){
                int position=c.getInt(0);
                if(position<0||position>=profiles.size()||!c.getString(1).equals(ProfileList.identityAt(profiles,position)))return null;
                indices.add(position);
            }
        }
        return indices;
    }
    synchronized List<Profile> loadProfiles(){
        List<ProfileList.StoredProfile> result=new ArrayList<>();
        try(Cursor c=getReadableDatabase().query("profile_rows",new String[]{"raw","identity","name","endpoint","connection_label"},"kind=?",new String[]{PROFILES},null,null,"position")){
            while(c.moveToNext())result.add(new ProfileList.StoredProfile(RelayRecordVault.open(c.getString(1),c.getString(0)),c.getString(1),c.getString(2),c.getString(3),c.getString(4)));
        }
        return new ProfileList.StoredSnapshot(result);
    }
    private String readProfiles(String key){
        StringBuilder out=new StringBuilder();
        try(Cursor c=getReadableDatabase().query("profile_rows",new String[]{"raw","identity"},"kind=?",new String[]{key},null,null,"position")){
            while(c.moveToNext())out.append(RelayRecordVault.open(c.getString(1),c.getString(0))).append('\n');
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
    synchronized Map<String,String> readPrefix(String prefix){
        Map<String,String> result=new HashMap<>();
        try(Cursor c=getReadableDatabase().query("state",new String[]{"key","value"},"substr(key,1,?)=?",new String[]{Integer.toString(prefix.length()),prefix},null,null,null)){
            while(c.moveToNext())result.put(c.getString(0),c.getString(1));
        }
        return result;
    }
    Editor edit(){return new Editor();}
    final class Editor {
        private final Map<String,String> changes=new LinkedHashMap<>();
        private final Map<String,List<Profile>> lists=new LinkedHashMap<>();
        Editor putString(String key,String value){lists.remove(key);changes.put(key,value);return this;}
        Editor putProfiles(String key,List<Profile> value){if(!profileKey(key))throw new IllegalArgumentException("Not a profile list");changes.remove(key);lists.put(key,new ArrayList<>(value));return this;}
        Editor putInt(String key,int value){return putString(key,Integer.toString(value));}
        Editor putBoolean(String key,boolean value){return putString(key,Boolean.toString(value));}
        Editor putStringSet(String key,Set<String> value){return putString(key,value==null?null:new JSONArray(value).toString());}
        Editor remove(String key){return putString(key,null);}
        boolean commit(){return write(changes,lists);}
        void apply(){if(!commit())Log.e("IglaStorage","Server state write failed");}
    }
    private synchronized boolean write(Map<String,String> changes,Map<String,List<Profile>> lists){
        SQLiteDatabase db;
        try{db=getWritableDatabase();db.beginTransaction();}
        catch(RuntimeException e){return false;}
        boolean successful=false;
        try{
            for(Map.Entry<String,List<Profile>> e:lists.entrySet())writeProfiles(db,e.getKey(),e.getValue());
            for(Map.Entry<String,String> e:changes.entrySet()){
                String key=e.getKey(),value=e.getValue();
                if(profileKey(key))writeProfiles(db,key,value==null||value.isEmpty()?Collections.emptyList():Subscription.decode(value));
                else if(sourceKey(key))writeSources(db,value);
                else if(value==null)db.delete("state","key=?",new String[]{key});
                else{ContentValues row=new ContentValues();row.put("key",key);row.put("value",value);if(db.insertWithOnConflict("state",null,row,SQLiteDatabase.CONFLICT_REPLACE)<0)throw new IllegalStateException("State write failed");}
            }
            db.setTransactionSuccessful();successful=true;
        }catch(Exception e){Log.e("IglaStorage","Server transaction rejected");}
        finally{try{db.endTransaction();}catch(RuntimeException failed){successful=false;}}
        if(successful){for(String key:lists.keySet())snapshots.remove(key);for(Map.Entry<String,String> e:changes.entrySet())if(profileKey(e.getKey())||sourceKey(e.getKey()))snapshots.remove(e.getKey());}
        return successful;
    }
    private static void writeProfiles(SQLiteDatabase db,String kind,List<Profile> profiles){
        if(profiles.isEmpty()){db.delete("profile_rows","kind=?",new String[]{kind});return;}
        Map<String,String> before=new HashMap<>();Map<String,Integer> positions=new HashMap<>();
        try(Cursor c=db.query("profile_rows",new String[]{"identity","raw","position"},"kind=?",new String[]{kind},null,null,null)){
            while(c.moveToNext()){before.put(c.getString(0),RelayRecordVault.open(c.getString(0),c.getString(1)));positions.put(c.getString(0),c.getInt(2));}
        }
        int pos=0;
        Set<String> seen=new HashSet<>();
        for(Profile p:profiles){
            String id=ProfileList.identity(p);
            if(!seen.add(id))throw new IllegalArgumentException("Duplicate profile identity");
            String old=before.remove(id);Integer oldPos=positions.remove(id);
            ContentValues row=new ContentValues();row.put("position",pos);
            if(!p.raw.equals(old)){
                String name=ProfileList.displayName(p),endpoint=ProfileList.endpointGroup(p);
                row.put("raw",NodeType.of(p)==NodeType.RELAY?RelayRecordVault.seal(id,p.raw):p.raw);row.put("name",name);row.put("endpoint",endpoint);row.put("connection_label",ProfileList.connectionLabel(p));row.put("protocol",p.protocol);
                row.put("name_key",ProfileList.groupKey(name));row.put("endpoint_key",ProfileList.groupKey(endpoint));
                row.put("search_name",name.toLowerCase(Locale.ROOT));row.put("search_endpoint",endpoint.toLowerCase(Locale.ROOT));row.put("search_connection",ProfileList.connectionLabel(p).toLowerCase(Locale.ROOT));
                if(old==null){row.put("kind",kind);row.put("identity",id);db.insertOrThrow("profile_rows",null,row);}
                else if(db.update("profile_rows",row,"kind=? AND identity=?",new String[]{kind,id})!=1)throw new IllegalStateException("Profile update failed");
            }else if(oldPos==null||oldPos!=pos){if(db.update("profile_rows",row,"kind=? AND identity=?",new String[]{kind,id})!=1)throw new IllegalStateException("Profile reorder failed");}
            pos++;
        }
        for(String id:before.keySet())db.delete("profile_rows","kind=? AND identity=?",new String[]{kind,id});
    }
    private static void writeSources(SQLiteDatabase db,String raw)throws Exception{
        List<SubscriptionSources.Entry> entries=SubscriptionSources.read(raw==null?"[]":raw);
        Map<String,String> metadata=new HashMap<>();Map<String,Integer> positions=new HashMap<>();
        try(Cursor c=db.query("sources",new String[]{"id","position","metadata"},null,null,null,null,null)){
            while(c.moveToNext()){metadata.put(c.getString(0),c.getString(2));positions.put(c.getString(0),c.getInt(1));}
        }
        Set<String> requested=new HashSet<>();for(SubscriptionSources.Entry e:entries)requested.add(e.id);
        for(String id:metadata.keySet())if(!requested.contains(id))db.delete("sources","id=?",new String[]{id});
        int pos=0;
        for(SubscriptionSources.Entry e:entries){
            JSONObject meta=e.serialize();meta.remove("seen");meta.remove("members");
            String json=meta.toString();boolean existing=metadata.containsKey(e.id);
            if(!existing||!json.equals(metadata.get(e.id))||positions.get(e.id)!=pos){
                ContentValues source=new ContentValues();source.put("position",pos);source.put("name_key",(e.type==null?"legacy":e.type.name())+":"+ProfileList.groupKey(e.title));source.put("metadata",json);
                if(!existing){source.put("id",e.id);db.insertOrThrow("sources",null,source);}
                else if(db.update("sources",source,"id=?",new String[]{e.id})!=1)throw new IllegalStateException("Source update failed");
            }
            pos++;
            Map<String,Integer> previous=new HashMap<>();
            try(Cursor c=db.query("source_members",new String[]{"identity","current_member"},"source_id=?",new String[]{e.id},null,null,null)){
                while(c.moveToNext())previous.put(c.getString(0),c.getInt(1));
            }
            for(String id:e.seen){
                int current=e.members.contains(id)?1:0;Integer old=previous.remove(id);
                if(old==null){ContentValues member=new ContentValues();member.put("source_id",e.id);member.put("identity",id);member.put("current_member",current);db.insertOrThrow("source_members",null,member);}
                else if(old!=current){ContentValues member=new ContentValues();member.put("current_member",current);if(db.update("source_members",member,"source_id=? AND identity=?",new String[]{e.id,id})!=1)throw new IllegalStateException("Membership update failed");}
            }
            for(String id:previous.keySet())db.delete("source_members","source_id=? AND identity=?",new String[]{e.id,id});
        }
    }
}
