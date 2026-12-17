package pro.igla.vpn;
import android.content.Context;
import android.graphics.*;
import android.view.View;
/** 0.9.9 brand concept: blue/cyan light ribbons, no landscape. */
final class IglaBrandBackdrop extends View {
 private final Paint p=new Paint(Paint.ANTI_ALIAS_FLAG);private final Path path=new Path();private boolean active;
 IglaBrandBackdrop(Context c){super(c);}
 void setActive(boolean b){if(active!=b){active=b;invalidate();}}
 @Override protected void onDraw(Canvas c){
  super.onDraw(c);float w=getWidth(),h=getHeight();if(w<=0||h<=0)return;
  p.setShader(new LinearGradient(0,0,w,h,0xff101b48,0xff090f31,Shader.TileMode.CLAMP));p.setStyle(Paint.Style.FILL);c.drawRoundRect(0,0,w,h,24,24,p);
  p.setShader(new RadialGradient(w*.50f,h*.52f,Math.max(w,h)*.58f,new int[]{active?0xff174995:0xff1c316c,0x00101a42},null,Shader.TileMode.CLAMP));c.drawRect(0,0,w,h,p);
  path.reset();path.moveTo(0,h*.76f);path.cubicTo(w*.24f,h*.26f,w*.63f,h*.80f,w,h*.10f);path.lineTo(w,h*.36f);path.cubicTo(w*.56f,h*.96f,w*.23f,h*.43f,0,h*.95f);path.close();
  p.setShader(new LinearGradient(0,h,w,0,new int[]{0x00264bdd,active?0x9941b6ff:0x773e6ff4,0x885b57dc},null,Shader.TileMode.CLAMP));c.drawPath(path,p);p.setShader(null);
 }
}
