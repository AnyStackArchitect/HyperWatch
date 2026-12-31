// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Drawing;
using System.Reflection;
using System.Windows.Forms;
using HyperWatch.Setup;

internal static class SetupNoteLayoutOffline
{
    private static int checks;
    private static void Check(bool value,string message){if(!value)throw new Exception(message);checks++;}
    [STAThread]
    public static int Main()
    {
        try{
            Environment.SetEnvironmentVariable("HYPERWATCH_VISUAL_PROOF","true");
            Application.EnableVisualStyles();Application.SetCompatibleTextRenderingDefault(false);
            BindingFlags flags=BindingFlags.Instance|BindingFlags.NonPublic;
            using(SetupForm owner=new SetupForm()){
                string text="Core only installs monitoring independently of WSL. Local managed setup requires a verified gateway bundle matching this package and an HTTPS publication name. Setup provisions its restricted account and native runtime; guest acceptance remains separate. External gateway pairing is not available through Setup.";
                foreach(float size in new float[]{9,12,15})using(Font font=new Font("Segoe UI",size)){
                    Label note=(Label)typeof(SetupForm).GetMethod("Note",flags).Invoke(owner,new object[]{text});note.Font=font;
                    Panel body=new Panel();body.Controls.Add(note);
                    using(Panel page=(Panel)typeof(SetupForm).GetMethod("Page",flags).Invoke(owner,new object[]{"Layout fixture","Wrapped text must remain readable.",body})){
                        foreach(int width in new int[]{690,430,300,600}){
                            page.Width=width;page.PerformLayout();body.PerformLayout();page.PerformLayout();
                            int required=note.GetPreferredSize(new Size(note.Width,0)).Height;
                            Check(note.ClientSize.Height>=required,"SETUP_NOTE_TEXT_CLIPPED: font="+size+" width="+note.Width+" actual="+note.ClientSize.Height+" required="+required);
                            Check(note.Right<=body.ClientSize.Width,"SETUP_NOTE_HORIZONTAL_OVERFLOW");
                        }
                        body.SuspendLayout();
                        try{
                            note.Height=1;
                            List<string> errors=new List<string>();
                            typeof(SetupForm).GetMethod("ValidateVisualContainment",BindingFlags.Static|BindingFlags.NonPublic).Invoke(null,new object[]{page,"fixture",errors});
                            Check(errors.Exists(value=>value.Contains("PageNote clips its native wrapped text")),"SETUP_NOTE_CLIPPING_NOT_REJECTED_BY_VISUAL_GATE");
                        }finally{body.ResumeLayout();}
                    }
                }
            }
            // The Welcome banner receives its text after the page was built.
            using(SetupForm owner=new SetupForm()){
                Label banner=(Label)typeof(SetupForm).GetField("stateBanner",flags).GetValue(owner);Control body=banner.Parent;int usual=banner.Height;
                string message="A prior Install was rolled back after its services started. Choose Clean up failed install to move the retained data into protected uninstall evidence and clear the verified Setup leftovers.";
                foreach(float size in new float[]{9,12,15})using(Font font=new Font("Segoe UI",size)){
                    banner.Font=font;banner.Text="Short.";banner.Text=message;
                    int required=banner.GetPreferredSize(new Size(banner.Width,0)).Height;
                    Check(banner.ClientSize.Height>=required,"SETUP_STATE_BANNER_TEXT_CLIPPED: font="+size+" actual="+banner.ClientSize.Height+" required="+required);
                    Check(banner.Right<=body.ClientSize.Width,"SETUP_STATE_BANNER_HORIZONTAL_OVERFLOW");
                    banner.Text="Short.";Check(banner.Height>=usual,"SETUP_STATE_BANNER_MINIMUM_HEIGHT");
                }
            }
            Console.WriteLine("{\"verdict\":\"PASS_NATIVE_WINFORMS_NOTE_LAYOUT_ONLY\",\"checks\":"+checks+",\"physicalDisplayQualified\":false,\"servicesChanged\":false,\"gatewayInstalled\":false}");return 0;
        }catch(Exception error){Console.Error.WriteLine(error.ToString());return 1;}
    }
}
