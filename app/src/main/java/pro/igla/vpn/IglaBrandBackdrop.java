package pro.igla.vpn;
import android.content.Context;
import android.graphics.*;
import android.view.View;
/** Soft layered ribbons clipped to the hero, with a quiet area for labels. */
final class IglaBrandBackdrop extends View {
 private final Paint p=new Paint(Paint.ANTI_ALIAS_FLAG);
 private final Path path=new Path(),clip=new Path();
 private boolean active;private final boolean light;
 IglaBrandBackdrop(Context c,boolean l){super(c);light=l;}
 void setActive(boolean b){if(active!=b){active=b;invalidate();}}
 @Override protected void onDraw(Canvas c){
  super.onDraw(c);float w=getWidth(),h=getHeight();if(w<=0||h<=0)return;
  int saved=c.save();float d=getResources().getDisplayMetrics().density,r=24*d;
  clip.reset();clip.addRoundRect(0,0,w,h,r,r,Path.Direction.CW);c.clipPath(clip);
  p.setStyle(Paint.Style.FILL);
  p.setShader(new LinearGradient(0,0,w,h,new int[]{light?0xfff8fbff:0xff102e53,light?0xffe4f2ff:0xff0b2040,light?0xfff3f8ff:0xff081a35},null,Shader.TileMode.CLAMP));c.drawRect(0,0,w,h,p);
  p.setShader(new RadialGradient(w*.50f,h*.52f,Math.max(w,h)*.53f,new int[]{light?0x99a9d8fa:active?0x663080c5:0x333a6fa5,0x00000000},null,Shader.TileMode.CLAMP));c.drawRect(0,0,w,h,p);
  path.reset();path.moveTo(0,h*.72f);path.cubicTo(w*.28f,h*.43f,w*.69f,h*.83f,w,h*.23f);path.lineTo(w,h*.42f);path.cubicTo(w*.70f,h*.91f,w*.29f,h*.60f,0,h*.86f);path.close();
  p.setShader(new LinearGradient(0,h,w,h*.25f,new int[]{light?0x997bbdf4:0x880a72c2,light?0x664f9fe0:0x77145ca7,light?0xaa00cbe5:active?0xdd00c9e8:0x775da4cf},null,Shader.TileMode.CLAMP));c.drawPath(path,p);
  path.reset();path.moveTo(0,h*.83f);path.cubicTo(w*.29f,h*.59f,w*.70f,h*.91f,w,h*.42f);path.lineTo(w,h*.49f);path.cubicTo(w*.72f,h*.97f,w*.27f,h*.70f,0,h*.91f);path.close();
  p.setShader(new LinearGradient(0,h,w,h*.42f,new int[]{light?0xbb20c8e7:0xbb00cbe5,light?0x99539ce7:0x993b78da,light?0x8841b6ea:0xaa009fdc},null,Shader.TileMode.CLAMP));c.drawPath(path,p);
  p.setShader(null);p.setStyle(Paint.Style.STROKE);p.setStrokeWidth(d);p.setColor(light?0xccffffff:0xff305f87);c.drawRoundRect(.5f*d,.5f*d,w-.5f*d,h-.5f*d,r,r,p);
  p.setStyle(Paint.Style.FILL);c.restoreToCount(saved);
 }
}
