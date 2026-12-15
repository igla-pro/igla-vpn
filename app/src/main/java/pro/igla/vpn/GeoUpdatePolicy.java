package pro.igla.vpn;

import org.json.*;
import java.util.UUID;

/** Separate local consent, cadence and retry state; provider metadata never enables it. */
final class GeoUpdatePolicy {
 final SubscriptionSchedule schedule;
 final String revision;
 final long lastSuccess;
 final String result;
 GeoUpdatePolicy(SubscriptionSchedule s,String revision,long success,String result){
  if(s.choiceHours<0||s.providerHours!=0||success<0||revision==null||revision.length()>64)throw new IllegalArgumentException("Invalid geo schedule");
  this.schedule=s;this.revision=revision;lastSuccess=success;this.result=result;
 }
 static GeoUpdatePolicy defaults(){return new GeoUpdatePolicy(SubscriptionSchedule.defaults(),"initial",0,"");}
 GeoUpdatePolicy configure(int hours,boolean wifi,boolean consent,long now){
  if(hours!=0&&(hours<1||hours>168))throw new IllegalArgumentException("Invalid geo interval");
  SubscriptionSchedule configured=schedule.configure(hours,wifi,consent,lastSuccess,now);
  // Zero is the never-checked sentinel, not an actual successful epoch.
  // First installation is due immediately, even on a clock near the epoch.
  if(hours>0&&lastSuccess==0)
   configured=new SubscriptionSchedule(hours,0,wifi,consent,now,0);
  return new GeoUpdatePolicy(configured,UUID.randomUUID().toString(),lastSuccess,result);
 }
 GeoUpdatePolicy success(long now,boolean changed){
  return new GeoUpdatePolicy(schedule.succeeded(0,now),revision,now,changed?"Геобазы обновлены":"Каталог актуален");
 }
 GeoUpdatePolicy failure(long now){
  return new GeoUpdatePolicy(schedule.failed(now),revision,lastSuccess,"Ошибка проверки; прежняя версия сохранена");
 }
 String serialize()throws JSONException{
  return new JSONObject().put("schedule",schedule.serialize()).put("revision",revision).put("lastSuccess",lastSuccess).put("result",result).toString();
 }
 static GeoUpdatePolicy parse(String raw)throws JSONException{
  if(raw==null)return defaults();
  JSONObject j=new JSONObject(raw);
  return new GeoUpdatePolicy(SubscriptionSchedule.parse(j.getJSONObject("schedule")),j.getString("revision"),j.getLong("lastSuccess"),j.optString("result",""));
 }
}
