package k;
import java.util.*;
public class K {
    int total; static int count; final List<String> names = new ArrayList<>();
    K(int start) { total = start; }
    int add(int a, int b) { total += a * b + 7; count++; return total - (a << 2); }
    static long mix(long a, int b) { return (a ^ b) >>> 3 | a % b; }
    String join(String[] x) { StringBuilder s = new StringBuilder("<"); for (int i = 0; i < x.length; i++) { s.append(x[i]).append(i == 0 ? '-' : '+'); } return s.append('>').toString(); }
    int swap(int[] v) { int i = 0; v[i++] = v[i] + total; return v[i--] - next(v); }
    int next(int[] v) { return total++ + v[0]; }
    void each() { names.forEach(this::see); names.removeIf(n -> n.length() > 3); }
    void see(String s) { System.out.println(s); }
    int safe(String s) { try { return Integer.parseInt(s); } catch (NumberFormatException e) { return -1; } finally { count--; } }
    int pick(int n) { switch (n) { case 1: return 10; case 2: return 20; case 900: return 30; default: return 0; } }
    int near(int n) { switch (n) { case -2: return 1; case -1: return 2; case 0: return 3; case 1: return next(null); default: return 5; } }
    long order(long[] a, int i) { return a[i] = total = i + next(null); }
}
