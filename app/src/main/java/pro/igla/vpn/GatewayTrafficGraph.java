package pro.igla.vpn;
import android.content.Context;
import android.graphics.*;
import android.view.View;
import java.util.Locale;
/** A bounded live chart; no fabricated samples. Values are gateway TUN bytes/s converted to bits/s. */
final class GatewayTrafficGraph extends View {
 private final long[] down=new long[30],up=new long[30];private int count;private long last;
 private final Paint paint=new Paint(Paint.ANTI_ALIAS_FLAG);private final IglaUi palette;
 GatewayTrafficGraph(Context c){super(c);palette=IglaUi.load(c);}
 static long number(String s,String k){try{return Long.parseLong(GatewayTunPolicy.field(s,k));}catch(Exception e){return -1;}}
 static String rate(long n){return n<0?"—":String.format(Locale.ROOT,"%.2f Мбит/с",n/1000000.0);}
 void reset(){count=0;last=0;invalidate();}
 void sample(long d,long u){long now=android.os.SystemClock.elapsedRealtime();if(d<0||u<0||now-last<900)return;last=now;if(count==down.length){System.arraycopy(down,1,down,0,count-1);System.arraycopy(up,1,up,0,count-1);count--;}down[count]=d;up[count++]=u;invalidate();}
 @Override protected void onDraw(Canvas c){super.onDraw(c);if(count<2)return;long max=1;for(int i=0;i<count;i++)max=Math.max(max,Math.max(down[i],up[i]));float h=getHeight()-8,w=getWidth()-8;draw(c,down,max,w,h,palette.light?0xff007fba:0xff36d7ef);draw(c,up,max,w,h,palette.light?0xff6e47c6:0xffa0a3ff);}
 private void draw(Canvas c,long[] a,long max,float w,float h,int color){Path p=new Path();for(int i=0;i<count;i++){float x=4+w*i/(down.length-1),y=4+h*(1-a[i]/(float)max);if(i==0)p.moveTo(x,y);else p.lineTo(x,y);}paint.setColor(color);paint.setStyle(Paint.Style.STROKE);paint.setStrokeWidth(2.5f*getResources().getDisplayMetrics().density);c.drawPath(p,paint);}
}
