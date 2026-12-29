// Decodes the constants, functions and modules of a program that was compiled with Nuitka.
//
// This starts NuitkaAnalysis.py, which does the work and needs PyGhidra. It is written in
// Java so that it can say what to do if Ghidra was started without PyGhidra.
//
// @category Nuitka
// @menupath Tools.Nuitka.Analyze
import generic.jar.ResourceFile;
import ghidra.app.script.*;

public class NuitkaGhidra extends GhidraScript {

	@Override
	protected void run() throws Exception {
		ResourceFile analysis = new ResourceFile(getSourceFile().getParentFile(), "NuitkaAnalysis.py");
		GhidraScriptProvider provider = GhidraScriptUtil.getProvider(analysis);
		GhidraScript script;
		try {
			script = provider == null ? null : provider.getScriptInstance(analysis, errorWriter);
		}
		catch (GhidraScriptLoadException e) {
			script = null;
		}
		// Without PyGhidra there is no provider, a refusal, or the provider of Jython.
		if (script == null || !provider.getRuntimeEnvironmentName().contains("PyGhidra")) {
			String message = """
				Nothing was changed. This analysis needs Python, but Ghidra was started without PyGhidra.

				1. Save your work and close Ghidra.
				2. Start it with support/pyghidraRun (Windows: support\\pyghidraRun.bat) in the Ghidra folder.
				    The first start offers to install PyGhidra.
				3. Run this script again.

				Headless: support/pyghidraRun --headless, with the arguments of analyzeHeadless.""";
			println(message);
			if (!isRunningHeadless()) {
				popup(message);
			}
			return;
		}
		script.setScriptArgs(getScriptArgs());
		script.execute(state, getControls());
	}
}
