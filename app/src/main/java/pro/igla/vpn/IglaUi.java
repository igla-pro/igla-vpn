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
  bg=l?0xffeff4fc:0xff080e30;panel=l?0xffffffff:0xff19254b;ink=l?0xff17284b:0xfff5f7ff;
  muted=l?0xff4c6184:0xffb2c2e4;accent=l?0xff155cc9:0xff67dbfa;blue=l?0xff2456a8:0xff91acff;
  warning=l?0xff9b410d:0xffffb591;edge=l?0xffc8d5eb:0xff32477a;selected=l?0xffdceaff:0xff253c77;
  top=l?0xffe1ecff:0xff101a48;onAccent=l?0xffffffff:0xff080e30;
 }
 static IglaUi load(Context c){return new IglaUi(c.getSharedPreferences("igla_appearance",Context.MODE_PRIVATE).getBoolean("light",false));}
 static void save(Context c,boolean light){c.getSharedPreferences("igla_appearance",Context.MODE_PRIVATE).edit().putBoolean("light",light).apply();}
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
