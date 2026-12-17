package pro.igla.vpn;
import org.json.*;
/** Client-side Xray Vision UDP/443 compatibility, independent of global UDP policy. */
final class CallTransportPolicy {
 static String allowVisionUdp443(String base)throws JSONException{
  JSONObject root=new JSONObject(base);JSONArray out=root.optJSONArray("outbounds");if(out==null)return base;
  for(int i=0;i<out.length();i++){
   JSONObject p=out.getJSONObject(i);
   if(!"proxy".equals(p.optString("tag"))||!"vless".equals(p.optString("protocol")))continue;
   JSONObject s=p.optJSONObject("settings");
   if(s!=null&&"xtls-rprx-vision".equals(s.optString("flow"))){s.put("flow","xtls-rprx-vision-udp443");return root.toString();}
  }
  return base;
 }
 private CallTransportPolicy(){}
}
