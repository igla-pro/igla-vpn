package pro.igla.vpn;

import java.util.*;
/** Admission policy, not a packet filter. Read-only observations can NEVER supply enforcement proof. */
final class GatewayLivePolicy {
 static final String UNKNOWN="unknown";
 static String netAdmin(String status){
  if(status==null)return UNKNOWN;
  String value=null;
  for(String line:status.split("\\r?\\n")){
   if(!line.startsWith("CapEff:"))continue;
   if(value!=null)return UNKNOWN;
   value=line.substring(7).trim();
  }
  if(value==null||!value.matches("[0-9a-fA-F]{1,16}"))return UNKNOWN;
  try{return ((Long.parseUnsignedLong(value,16)&(1L<<12))!=0)?"yes":"no";}catch(NumberFormatException e){return UNKNOWN;}
 }
 static String exactState(String dump,String[] on,String[] off){
  if(dump==null)return UNKNOWN;
  Set<String> states=new HashSet<>();
  for(String line:dump.split("\\r?\\n")){
   String s=line.trim();
   if(s.equalsIgnoreCase("Log:"))break;
   for(String x:on)if(s.equalsIgnoreCase(x))states.add("enabled");
   for(String x:off)if(s.equalsIgnoreCase(x))states.add("disabled");
  }
  return states.size()==1?states.iterator().next():UNKNOWN;
 }
 static String hardware(String dump){return exactState(dump,new String[]{"Offload HALs started"},new String[]{"Offload disabled","Offload HALs not started"});}
 static String bpf(String dump){return exactState(dump,new String[]{"BPF offload enabled","BPF offload enabled: true","mIsBpfEnabled: true"},new String[]{"BPF offload disabled","BPF offload enabled: false","mIsBpfEnabled: false"});}
 static String forwardPolicy(String dump){
  if(dump==null)return UNKNOWN;String found=null;
  for(String line:dump.split("\\r?\\n")){
   String s=line.trim();
   if(!s.startsWith("-P FORWARD "))continue;
   String v=s.substring(11).trim();
   if(found!=null||!(v.equals("ACCEPT")||v.equals("DROP")))return UNKNOWN;
   found=v;
  }
  return found==null?UNKNOWN:found;
 }
 // Only evidence produced by an independent installed backend may be used here.
 // An upstream callback, offline packet tests, and a FORWARD policy alone are insufficient.
 static String blocker(boolean backend,boolean v4,boolean v6,boolean dns,boolean offload,boolean crash,boolean restore,boolean controlledEndpoint){
  if(!backend)return "NO_INDEPENDENT_ENFORCEMENT_BACKEND";
  if(!v4)return "IPV4_ENFORCEMENT_UNVERIFIED";
  if(!v6)return "IPV6_ENFORCEMENT_UNVERIFIED";
  if(!dns)return "DNS_ENFORCEMENT_UNVERIFIED";
  if(!offload)return "OFFLOAD_BYPASS_UNVERIFIED";
  if(!crash)return "PROCESS_DEATH_UNVERIFIED";
  if(!restore)return "RESTORE_UNVERIFIED";
  if(!controlledEndpoint)return "CONTROLLED_ENDPOINT_REQUIRED";
  return "EVIDENCE_COMPLETE";
 }
 // This release has no kernel-enforcement implementation. No toggles, callbacks,
 // report text, or cached diagnostic success can change the live admission decision.
 static String currentBlocker(){return blocker(false,false,false,false,false,false,false,false);}
 private GatewayLivePolicy(){}
}
