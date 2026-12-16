package pro.igla.vpn;
/** Fixed nonce exchange; never forwards to a non-loopback destination. */
final class GatewayOfflineEcho {
 private String nonce,challenge;private int port;private boolean done;
 String receive(String input,int sourcePort){
  if(done||input==null||sourcePort<1||sourcePort>65535)return null;
  if(input.matches("IGLA-QA-UDP:[0-9a-f]{32}")){
   String candidate=input.substring(12);
   if(nonce==null){nonce=candidate;port=sourcePort;byte[] bytes=new byte[16];new java.security.SecureRandom().nextBytes(bytes);StringBuilder hex=new StringBuilder();for(byte b:bytes)hex.append(Character.forDigit((b>>>4)&15,16)).append(Character.forDigit(b&15,16));challenge=hex.toString();}
   if(port==sourcePort&&nonce.equals(candidate))return "IGLA-QA-ACK:"+nonce+":"+challenge;
  }else if(nonce!=null&&port==sourcePort&&input.equals("IGLA-QA-DONE:"+nonce+":"+challenge))done=true;
  return null;
 }
 boolean done(){return done;}
}
