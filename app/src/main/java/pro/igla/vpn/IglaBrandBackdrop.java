package pro.igla.vpn;
import android.content.Context;
import android.graphics.*;
import android.view.View;
/** Layered brand ribbons inspired by the VPN launcher icon. */
final class IglaBrandBackdrop extends View {
 private final Paint p=new Paint(Paint.ANTI_ALIAS_FLAG);
 private final Path path=new Path(),clip=new Path();
 private boolean active;private final boolean light;
 IglaBrandBackdrop(Context c,boolean l){super(c);light=l;}
 void setActive(boolean b){if(active!=b){active=b;invalidate();}}
 @Override protected void onDraw(Canvas c){
  super.onDraw(c);float w=getWidth(),h=getHeight();if(w<=0||h<=0)return;
  int saved=c.save();float radius=24*getResources().getDisplayMetrics().density;
  clip.reset();clip.addRoundRect(0,0,w,h,radius,radius,Path.Direction.CW);c.clipPath(clip);
  p.setStyle(Paint.Style.FILL);
  p.setShader(new LinearGradient(0,h,w,0,light?0xffe4efff:0xff080f30,light?0xffd3f3ff:0xff103969,Shader.TileMode.CLAMP));c.drawRect(0,0,w,h,p);
  p.setShader(new RadialGradient(w*.50f,h*.42f,Math.max(w,h)*.58f,new int[]{light?0xfff4faff:active?0xff184b91:0xff1c316c,0x00000000},null,Shader.TileMode.CLAMP));c.drawRect(0,0,w,h,p);
  path.reset();path.moveTo(0,h*.76f);path.cubicTo(w*.27f,h*.49f,w*.70f,h*.85f,w,h*.18f);path.lineTo(w,h*.43f);path.cubicTo(w*.70f,h*.98f,w*.26f,h*.63f,0,h*.91f);path.close();
  p.setShader(new LinearGradient(0,h,w,h*.2f,new int[]{light?0x7743b9ed:0xaa008cde,light?0x553a7dd6:0x88335ab8,light?0x7743d6e5:active?0xbb00d6e9:0x77468ac9},null,Shader.TileMode.CLAMP));c.drawPath(path,p);
  path.reset();path.moveTo(0,h*.93f);path.cubicTo(w*.30f,h*.68f,w*.73f,h*.98f,w,h*.49f);path.lineTo(w,h*.59f);path.cubicTo(w*.75f,h*1.04f,w*.30f,h*.77f,0,h);path.close();
  p.setShader(new LinearGradient(0,h,w,h*.45f,new int[]{light?0x6645cbe3:0x9900d8ef,light?0x333a7dd6:0x44375bd0,light?0x6637b9e4:0x9900c7e6},null,Shader.TileMode.CLAMP));c.drawPath(path,p);
  p.setShader(null);c.restoreToCount(saved);
 }
}
