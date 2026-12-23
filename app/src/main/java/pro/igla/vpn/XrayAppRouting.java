package pro.igla.vpn;

/** Optional private native ABI. The old AAR must still decline app rules. */
final class XrayAppRouting {
    static final String UNKNOWN="igla-app:unknown";
    static final String PREFIX="igla-app:";
    static final String BINDING="io.nekohasekai.libv2ray.";
    static final String UNSUPPORTED="Правила приложений: требуется новое ядро Xray или sing-box";
    private XrayAppRouting(){}
    static boolean available(){
        if(!BuildConfig.SINGLE_APK_TUN||android.os.Build.VERSION.SDK_INT<29)return false;
        try{
            ClassLoader loader=XrayAppRouting.class.getClassLoader();
            Class<?> owner=Class.forName(BINDING+"AppOwner",false,loader);
            Class<?> lib=Class.forName(BINDING+"Libv2ray",false,loader);
            owner.getMethod("resolveAppOwner",int.class,String.class,int.class,String.class,int.class);
            lib.getMethod("setAppOwner",owner);
            return true;
        }catch(ReflectiveOperationException|LinkageError|SecurityException unavailable){
            return false;
        }
    }
    /** Use the actual compiled configuration, not mutable UI settings. */
    static boolean required(String config)throws org.json.JSONException{
        org.json.JSONObject routing=new org.json.JSONObject(config).optJSONObject("routing");
        org.json.JSONArray rules=routing==null?null:routing.optJSONArray("rules");
        if(rules!=null)for(int i=0;i<rules.length();i++){
            org.json.JSONObject r=rules.getJSONObject(i);
            org.json.JSONArray users=r.optJSONArray("user");
            if(users!=null)for(int j=0;j<users.length();j++)
                if(UNKNOWN.equals(users.optString(j)))return true;
        }
        return false;
    }
}
