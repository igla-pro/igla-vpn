package pro.igla.vpn;
import org.junit.Test;
import static org.junit.Assert.*;
import java.util.Arrays;
import java.util.Collections;
public class PreflightDiagnosticsTest {
 @Test public void nativeMessagesNeverLeakCredentials() {
  String secret="secret-UUID-123";
  String raw="REALITY handshake failed "+secret;
  CallLogPolicy.Entry entry=new CallLogPolicy.Entry("","","","E","Xray","",raw,raw);
  String summary=PreflightDiagnostics.summarize(Arrays.asList(entry,entry));
  assertTrue(summary.contains("REALITY"));
  assertTrue(summary.contains("ошибка TLS/рукопожатия: 2"));
  assertFalse(summary.contains(secret));
  assertFalse(summary.contains(raw));
 }
 @Test public void emptyFileDoesNotClaimSuccess() {
  assertTrue(PreflightDiagnostics.summarize(Collections.emptyList()).contains("причины отказа не зарегистрированы"));
 }
}
