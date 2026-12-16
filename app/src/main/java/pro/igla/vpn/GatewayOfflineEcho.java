package pro.igla.vpn;
/** Fixed nonce exchange; never forwards to a non-loopback destination. */
final class GatewayOfflineEcho {
 private String nonce;private int port;private boolean done;
 String receive(String input,int sourcePort){
  if(done||input==null||sourcePort<1||sourcePort>65535)return null;
  if(input.matches("IGLA-QA-UDP:[0-9a-f]{32}")){
   String candidate=input.substring(12);
   if(nonce==null){nonce=candidate;port=sourcePort;}
   if(port==sourcePort&&nonce.equals(candidate))return "IGLA-QA-ACK:"+nonce;
  }else if(nonce!=null&&port==sourcePort&&input.equals("IGLA-QA-DONE:"+nonce))done=true;
  return null;
 }
 boolean done(){return done;}
}
