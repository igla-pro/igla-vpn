package pro.igla.vpn;
import java.util.Locale;
final class IglaUiPolicy {
 static int screen(int page){return page>=0&&page<=2?page:0;}
 static String bytes(long n){if(n<0)return "—";if(n<1024)return n+" Б";if(n<1048576)return String.format(Locale.ROOT,"%.1f КиБ",n/1024.0);if(n<1073741824)return String.format(Locale.ROOT,"%.1f МиБ",n/1048576.0);return String.format(Locale.ROOT,"%.2f ГиБ",n/1073741824.0);}
 private IglaUiPolicy(){}
}
