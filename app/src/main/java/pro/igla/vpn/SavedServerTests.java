package pro.igla.vpn;

import org.json.JSONObject;

/** Last observation of each test type; independent of the resumable scan and its freshness rules. */
final class SavedServerTests {
    static final String PREFIX="profile_test_v1:";
    static final SavedServerTests EMPTY=new SavedServerTests(new JSONObject());
    private final JSONObject data;
    final long scanAt;
    private SavedServerTests(JSONObject data){this.data=data;scanAt=time("scan");}
    static SavedServerTests parse(String raw)throws org.json.JSONException{return new SavedServerTests(new JSONObject(raw));}
    String encode(){return data.toString();}
    private JSONObject row(String type){JSONObject row=data.optJSONObject(type);return row==null?new JSONObject():row;}
    private long time(String type){return row(type).optLong("at",0);}
    private SavedServerTests with(String type,JSONObject value){
        try{return new SavedServerTests(new JSONObject(data.toString()).put(type,value));}
        catch(org.json.JSONException impossible){throw new IllegalStateException(impossible);}
    }
    private SavedServerTests number(String type,double value,long at){
        try{return with(type,new JSONObject().put("at",at).put("value",Double.isFinite(value)?value:-1));}
        catch(org.json.JSONException impossible){throw new IllegalStateException(impossible);}
    }
    SavedServerTests tcp(long ms,long at){return number("tcp",ms,at);}
    SavedServerTests https(long ms,long at){return number("https",ms,at);}
    SavedServerTests speed(double mbps,long at){return number("speed",mbps,at);}
    SavedServerTests error(String error,long at){
        try{return with("error",new JSONObject().put("at",at).put("value",error==null?"":error));}
        catch(org.json.JSONException impossible){throw new IllegalStateException(impossible);}
    }
    SavedServerTests scan(ScanPolicy.Result r,long at){
        try{return with("scan",new JSONObject().put("at",at).put("ms",r.ms).put("mbps",r.mbps)
            .put("verdict",r.verdict.name()).put("problem",ScanPolicy.displayError(r)).put("complete",r.measurementCompleted)
            .put("bytes",r.downloadedBytes).put("byeDpi",r.byeDpiUsed()).put("udpOnly",r.udpOnly()));}
        catch(org.json.JSONException invalid){throw new IllegalStateException("Некорректный результат теста",invalid);}
    }
    long latestAt(){return Math.max(Math.max(scanAt,time("tcp")),Math.max(time("https"),Math.max(time("speed"),time("error"))));}
    Long tcpMs(){return time("tcp")>0?Long.valueOf(row("tcp").optLong("value",-1)):null;}
    Long httpsMs(){
        if(time("https")>=scanAt&&time("https")>0)return row("https").optLong("value",-1);
        return scanAt>0?Long.valueOf(row("scan").optLong("ms",-1)):null;
    }
    Double mbps(){
        if(time("speed")>=scanAt&&time("speed")>0)return row("speed").optDouble("value",-1);
        return scanAt>0?Double.valueOf(row("scan").optDouble("mbps",-1)):null;
    }
    String problem(){
        if(time("error")>=scanAt&&time("error")>0&&(time("error")>=time("https")||(!row("error").optString("value","").isEmpty()&&row("https").optLong("value",-1)<0)))return row("error").optString("value","");
        if(time("https")>=scanAt&&time("https")>0)return row("https").optLong("value",-1)<0?"Связь не подтверждена":"";
        return scanAt>0?row("scan").optString("problem",""):"";
    }
    String verdict(){return scanAt>0?row("scan").optString("verdict",""):"";}
}
