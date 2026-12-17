package pro.igla.vpn;
import java.util.*;
/** Pure bounded capture window. Retains verbatim process-local lines, not unrelated logcat. */
final class CallLogWindow {
 private final String pid,mark,start;
 private final int maxEntries,maxChars;
 private String endTime;
 private boolean found,ended,limited;
 private int seen,parsed,own,chars;
 private final ArrayList<CallLogPolicy.Entry> entries=new ArrayList<>();
 CallLogWindow(String pid,String mark,String start,int maxEntries,int maxChars){this.pid=pid;this.mark=mark;this.start=start;this.maxEntries=maxEntries;this.maxChars=maxChars;}
 synchronized void requestEnd(String time){endTime=time;}
 private static boolean between(String t,String a,String b){
  return a.compareTo(b)<=0?t.compareTo(a)>=0&&t.compareTo(b)<=0:t.compareTo(a)>=0||t.compareTo(b)<=0;
 }
 synchronized boolean accept(String line,String now){
  seen++;
  CallLogPolicy.Entry e=CallLogPolicy.parse(line);if(e==null)return false;
  parsed++;if(!pid.equals(e.pid))return false;own++;
  if("IglaCallQA".equals(e.tag)&&e.detail.trim().equals(mark+"_END")){ended=true;return true;}
  if("IglaCallQA".equals(e.tag)&&e.detail.trim().equals(mark)){
   if(!found){entries.clear();chars=0;limited=false;}found=true;return false;
  }
  if(!between(e.time,start,endTime==null?now:endTime))return false;
  if(entries.size()>=maxEntries||chars+line.length()>maxChars){limited=true;return false;}
  entries.add(e);chars+=line.length();return false;
 }
 synchronized boolean complete(){return found&&ended&&!limited;}
 synchronized boolean hasStart(){return found;}
 synchronized boolean hasEnd(){return ended;}
 synchronized List<CallLogPolicy.Entry> entries(){return new ArrayList<>(entries);}
 synchronized String status(){return "logcat: строк "+seen+" · разобрано "+parsed+" · PID igLA "+own+" · начало "+(found?"OK":"нет")+" · конец "+(ended?"OK":"нет")+(limited?" · достигнут предел памяти":"")+(found?"":" · использован интервал времени");}
}
