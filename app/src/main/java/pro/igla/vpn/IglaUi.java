package pro.igla.vpn;
import android.app.Activity;
import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.view.View;
import android.widget.*;
/** Single palette for the app UI. Theme selection never changes VPN settings. */
final class IglaUi {
 final boolean light;final int bg,panel,ink,muted,accent,blue,warning,edge,selected,top,onAccent;
 private IglaUi(boolean l){
  light=l;
  bg=l?0xffeef3fb:0xff07142e;panel=l?0xfff9fbff:0xff102443;ink=l?0xff142647:0xfff5f8ff;
  muted=l?0xff4d6381:0xffb4c6df;accent=l?0xff075fc7:0xff46ddf4;blue=l?0xff2456a8:0xff89b9ef;
  warning=l?0xff9b410d:0xffffb591;edge=l?0xffd6e5f7:0xff2a4d75;selected=l?0xffdbeafe:0xff153861;
  top=l?0xffe4effc:0xff0a1c3a;onAccent=l?0xffffffff:0xff07142e;
 }
 static String mode(Context c){return IglaUiPolicy.mode(c.getSharedPreferences("igla_appearance",Context.MODE_PRIVATE).getString("mode",IglaUiPolicy.AUTO));}
 static IglaUi load(Context c){return new IglaUi(IglaUiPolicy.isLight(mode(c),java.util.Calendar.getInstance().get(java.util.Calendar.HOUR_OF_DAY)));}
 static void saveMode(Context c,String mode){c.getSharedPreferences("igla_appearance",Context.MODE_PRIVATE).edit().putString("mode",IglaUiPolicy.mode(mode)).apply();}
 static void save(Context c,boolean light){saveMode(c,light?IglaUiPolicy.LIGHT:IglaUiPolicy.DARK);}
 static String modeLabel(Context c){String mode=mode(c);return IglaUiPolicy.LIGHT.equals(mode)?"Светлая":IglaUiPolicy.DARK.equals(mode)?"Тёмная":"Авто (07:00–19:00 светлая)";}
 int theme(){return light?R.style.IglaLight:R.style.IglaDark;}
 int dp(Context c,int n){return Math.round(n*c.getResources().getDisplayMetrics().density);}
 void bars(Activity a){
  a.getWindow().setStatusBarColor(bg);a.getWindow().setNavigationBarColor(bg);
  a.getWindow().getDecorView().setSystemUiVisibility(light?View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR|View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR:0);
 }
 GradientDrawable shape(Context c,int color,int radius,boolean border){GradientDrawable d=new GradientDrawable();d.setColor(color);d.setCornerRadius(dp(c,radius));if(border)d.setStroke(dp(c,1),edge);return d;}
 void action(Button b,boolean primary){b.setAllCaps(false);b.setTextColor(primary?onAccent:ink);b.setBackground(new RippleDrawable(ColorStateList.valueOf(0x406080cc),shape(b.getContext(),primary?accent:panel,14,!primary),null));b.setMinHeight(dp(b.getContext(),48));b.setMinimumHeight(dp(b.getContext(),48));}
 void space(LinearLayout parent,View child){LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(-1,-2);p.bottomMargin=dp(parent.getContext(),10);parent.addView(child,p);}
 void field(Spinner s){s.setBackground(shape(s.getContext(),panel,14,true));s.setPadding(dp(s.getContext(),12),dp(s.getContext(),8),dp(s.getContext(),12),dp(s.getContext(),8));s.setMinimumHeight(dp(s.getContext(),48));}
 void check(CheckBox c){c.setTextColor(ink);c.setButtonTintList(new ColorStateList(new int[][]{new int[]{android.R.attr.state_checked},new int[]{}},new int[]{accent,muted}));c.setMinimumHeight(dp(c.getContext(),48));}
}
