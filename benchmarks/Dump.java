import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.address.*;
import java.io.*;
public class Dump extends GhidraScript {
  public void run() throws Exception {
    PrintWriter w = new PrintWriter(new FileWriter(getScriptArgs()[0]));
    long b = currentProgram.getImageBase().getOffset();
    for (Function f : currentProgram.getFunctionManager().getFunctions(true)) w.println("F " + Long.toHexString(f.getEntryPoint().getOffset() - b));
    ReferenceIterator it = currentProgram.getReferenceManager().getReferenceIterator(currentProgram.getMinAddress());
    while (it.hasNext()) { Reference r = it.next(); if (r.getToAddress().isMemoryAddress() && r.getFromAddress().isMemoryAddress())
      w.println("R " + Long.toHexString(r.getFromAddress().getOffset() - b) + " " + Long.toHexString(r.getToAddress().getOffset() - b) + " " + r.getReferenceType()); }
    w.close();
  }
}
