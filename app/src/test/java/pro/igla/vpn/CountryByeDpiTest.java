package pro.igla.vpn;
import org.junit.Test;
import static org.junit.Assert.*;
import java.util.*;
public class CountryByeDpiTest {
    @Test public void countryComesFromRoutingNotServer(){
        assertEquals("RU",CountryByeDpi.country(RoutingSettings.Mode.COUNTRY_RU));
        assertEquals("RU",CountryByeDpi.country(RoutingSettings.Mode.COUNTRY_RU_BLOCKED));
        assertEquals("CN",CountryByeDpi.country(RoutingSettings.Mode.COUNTRY_CN));
        assertEquals("",CountryByeDpi.country(RoutingSettings.Mode.GLOBAL));
        assertEquals("",CountryByeDpi.country(RoutingSettings.Mode.COUNTRY_AUTO));
        for(RoutingSettings.Mode mode:CountryRouting.manualModes())
            assertFalse(CountryByeDpi.bundled(CountryByeDpi.country(mode)).isEmpty());
    }
    @Test public void csvIsRestrictedToHttpsPublicNamesAndSafeCategories(){
        String csv="url,category_code,category_description\nhttps://www.example.com/,NEWS,news\nhttps://www.example.com/foo,COMM,duplicate\nhttp://plain.example.org/,NEWS,news\nhttps://127.0.0.1/,NEWS,ip\nhttps://test.local/,NEWS,local\nhttps://bad.example.org:8443/,NEWS,port\nhttps://adult.example.org/,PORN,adult\nhttps://user@bad.example.net/,NEWS,user\nhttps://www.example.net/,COMM,chat";
        assertEquals(Arrays.asList("www.example.com","www.example.net"),CountryByeDpi.parseCsv(csv));
    }
    @Test public void rankCoverageBeforeLatencyAndExcludeZero(){
        CountryByeDpi.Row none=new CountryByeDpi.Row("none",0,4,-1);
        CountryByeDpi.Row fast=new CountryByeDpi.Row("fast",2,4,50);
        CountryByeDpi.Row full=new CountryByeDpi.Row("full",4,4,900);
        CountryByeDpi.Row slow=new CountryByeDpi.Row("slow",2,4,500);
        assertEquals(Arrays.asList(full,fast,slow,none),CountryByeDpi.rank(Arrays.asList(none,slow,full,fast)));
        assertFalse(none.passed());assertTrue(fast.passed());
        assertFalse(new CountryByeDpi.Row("invalid",5,4,1).passed());
    }
}
