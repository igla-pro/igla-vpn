package pro.igla.vpn;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Read-only, bounded diagnostic plan. No winner/cache/scan changes. */
final class ByeDpiComparison {
    static final long HTTPS_BUDGET_MS=12000;
    static final ByeDpiScanner.Strategy CONTROL=new ByeDpiScanner.Strategy("Без модификации",Collections.emptyList());
    static final class Request {
        final Profile profile;
        final String engineMode;
        Request(Profile profile,String engineMode){this.profile=profile;this.engineMode=engineMode;}
    }
    static final class Plan {
        final ByeDpiScanner.Strategy current,alternative;
        final boolean cached;
        Plan(ByeDpiScanner.Strategy current,ByeDpiScanner.Strategy alternative,boolean cached){
            this.current=current;this.alternative=alternative;this.cached=cached;
        }
        String currentLabel(){return cached?"Текущая стратегия":"Кандидат (нет сохранённой стратегии)";}
    }
    static Plan plan(ByeDpiScanner.Strategy verified,List<ByeDpiScanner.Strategy> catalog){
        List<ByeDpiScanner.Strategy> modified=new ArrayList<>();
        for(ByeDpiScanner.Strategy s:catalog)if(!s.args.isEmpty())modified.add(s);
        ByeDpiScanner.Strategy current=verified!=null?verified:modified.isEmpty()?null:modified.get(0);
        ByeDpiScanner.Strategy alternative=null;
        for(ByeDpiScanner.Strategy s:modified)if(current!=null&&!s.args.equals(current.args)){
            alternative=s;break;
        }
        return new Plan(current,alternative,verified!=null);
    }
    enum Status { PASS, FAIL, ERROR, SKIPPED }
    static final class Outcome {
        final Status status;
        final long ms;
        final String detail;
        Outcome(Status status,long ms,String detail){this.status=status;this.ms=ms;this.detail=detail;}
        static Outcome skipped(){return new Outcome(Status.SKIPPED,-1,"Нет стратегии в каталоге");}
        String summary(){return status==Status.PASS?"PASS · "+ms+" мс":status==Status.FAIL?"FAIL · HTTPS":
            status==Status.ERROR?"ERROR · инфраструктура/настройка":"Не выполнено";}
    }
    static String conclusion(Outcome direct,Outcome control,Outcome current,Outcome alternative){
        if(direct.status==Status.ERROR||control.status==Status.ERROR)
            return "Контрольная проверка не завершена корректно; причину сравнить нельзя.";
        if(direct.status==Status.PASS&&control.status==Status.PASS&&current.status==Status.FAIL)
            return alternative.status==Status.PASS
                ?"Альтернатива прошла: результат зависит от стратегии. Повторите для подтверждения."
                :"Без модификации работает, с проверяемой стратегией нет: вероятно, влияет стратегия.";
        if(direct.status==Status.PASS&&control.status==Status.FAIL)
            return current.status==Status.PASS||alternative.status==Status.PASS
                ?"Цепочка со стратегией работает, без модификации нет: результат зависит от режима."
                :"Обычный VPN работает, контрольная цепочка нет: исследовать SOCKS/цепочку и сетевой путь, а не только стратегию.";
        if(direct.status==Status.FAIL&&control.status==Status.FAIL)
            return current.status==Status.PASS||alternative.status==Status.PASS
                ?"Одна из стратегий прошла при отказе обоих контролей. Повторите для подтверждения."
                :"Не прошёл и обычный VPN: нет успешного контроля; отказ нельзя приписать ByeDPI.";
        if(direct.status==Status.PASS&&control.status==Status.PASS&&current.status==Status.PASS)
            return alternative.status==Status.FAIL
                ?"Текущая стратегия работает, альтернативная нет. Отказ текущей не воспроизведён."
                :"Отказ текущей стратегии не воспроизведён. Если при подключении нет трафика, проверить TUN отдельно.";
        if(alternative.status==Status.PASS&&current.status==Status.FAIL)
            return "Альтернатива прошла, текущая стратегия нет. Повторите для подтверждения.";
        return "Данных недостаточно для однозначной причины. Повторите сравнение на той же сети.";
    }
    static String label(ByeDpiScanner.Strategy s){
        return s==null?"—":s.name+" ("+(s.args.isEmpty()?"без параметров":String.join(" ",s.args))+")";
    }
}
