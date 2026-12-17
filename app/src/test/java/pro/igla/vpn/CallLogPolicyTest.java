package pro.igla.vpn;
import org.junit.Test;import static org.junit.Assert.*;
public class CallLogPolicyTest{
 @Test public void safeWordsOnly(){
  String raw="12-17 16:00:00.123 42 43 W native: failed to dial tcp: secret.example.com:443 192.0.2.1 2001:db8::1 vless://password@host UUID=abcd1234 connection refused Bearer opaque-token";
  CallLogPolicy.Entry e=CallLogPolicy.parse(raw);assertNotNull(e);assertEquals("12-17 16:00:00.123",e.time);assertTrue(e.detail.contains("failed to dial tcp"));assertTrue(e.detail.contains("connection refused"));
  for(String secret:new String[]{"secret.example","192.0","2001","password","abcd1234","opaque-token"})assertFalse(e.line().contains(secret));
  assertTrue(e.matches(1));assertTrue(e.matches(3));assertFalse(e.matches(4));
 }
 @Test public void categoriesAndMalformed(){
  assertNull(CallLogPolicy.parse("raw secret"));
  assertEquals("UDP+DNS+ROUTING/TUN",CallLogPolicy.category("udp dns dispatch tun"));
  assertEquals("[скрыто]",CallLogPolicy.safe("token-secret another-secret"));
 }
}
