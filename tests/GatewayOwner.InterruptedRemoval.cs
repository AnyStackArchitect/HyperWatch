// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using HyperWatch.GatewayOwner;
using Microsoft.Win32.SafeHandles;

internal static partial class GatewayOwnerOffline
{
    private const string RemovalUnregister="10000000-0000-4000-8000-000000000001",RemovalOwner="20000000-0000-4000-8000-000000000002",RemovalArchive="30000000-0000-4000-8000-000000000003",
        RemovalWitness="40000000-0000-4000-8000-000000000004",RemovalKey="50000000-0000-4000-8000-000000000005",RemovalFolder="11223344:0000000000000001:0000000000000002",RemovalHive="11223344:0000000000000003:0000000000000004";
    private static GatewayRecord RemovalStopped()
    {GatewayRecord record=ControllerStore().Read();record.Phase="stopped";record.PossiblyRunning=false;record.Pending="";record.OperationId="";return record;}
    private static string[] RemovalFacts()
    {return new string[]{RemovalUnregister,RemovalOwner,RemovalArchive,new string('a',64),new string('b',64),RemovalWitness,RemovalKey,RemovalFolder,RemovalHive};}
    private static GatewayBundleEntry[] RemovalBundle()
    {return new GatewayBundleEntry[]{new GatewayBundleEntry{Role="rootfs",Name="rootfs.tar",Sha256=new string('c',64),Bytes=900000000},new GatewayBundleEntry{Role="supervisor",Name="supervisor.py",Sha256=new string('d',64),Bytes=5000}};}
    private static GatewayBuildIdentity RemovalBuild(string commit,string tree){return new GatewayBuildIdentity(commit,tree,new string('f',64));}
    private static GatewayRemovalPlan RemovalPlan(){return new GatewayRemovalPlan(RemovalStopped(),RemovalFacts(),RemovalBundle(),4321,638700000000000000L);}
    private static void InterruptedRemovalCases()
    {RemovalPlanCases();RemovalPlanFileCases();RemovalHelperCases();RemovalContinuationCases();RecordedTreeCases();}
    private static void RemovalPlanCases()
    {
        GatewayRemovalPlan plan=RemovalPlan();GatewayRecord stopped=RemovalStopped();
        // The five records of one removal, and nothing else.
        GatewayRecord[] images=Enumerable.Range(0,5).Select(delegate(int step){return plan.Image(step);}).ToArray();
        for(int step=0;step<5;step++)
        {
            GatewayRecord image=images[step];Check(image.Revision==stopped.Revision+step && plan.Find(image)==step && plan.Started(image)==(step>0) && !image.PossiblyRunning);
            Check(image.Phase==(step<2?"stopped":step<4?"profile":"removed") && image.Pending==(step==1?"unregister":step==3?"remove-owner":""));
            Check(image.OperationId==(step==1?RemovalUnregister:step==3?RemovalOwner:"") && (image.Registration=="")==(step>1) && (image.Storage=="")==(step>1) && (image.StorageIdentity=="")==(step>1) && (image.DiskIdentity=="")==(step>1));
            Check((image.Credential.Length==0)==(step==4) && image.OwnerSid==stopped.OwnerSid && image.Profile==stopped.Profile && image.InstallationId==stopped.InstallationId);
            if(step>0){GatewayRemovalWritePolicy.Assert(images[step-1],image,true,true,true);checks++;}
            // Any difference makes it another record.
            foreach(Action<GatewayRecord> change in new Action<GatewayRecord>[]{delegate(GatewayRecord record){record.Revision+=5;},delegate(GatewayRecord record){record.SourceTree=new string('9',40);},delegate(GatewayRecord record){record.InstallationId=RemovalKey;}})
            {
                GatewayRecord other=image.Copy();change(other);try{other.Validate();}catch(OwnerFailure){continue;}Check(plan.Find(other)==-1);
                if(step==0 || step==2)Check(!plan.Started(other));else Reject("GW_REMOVAL_RESUME_STATE",delegate{plan.Started(other);});
            }
        }
        foreach(int step in new int[]{-1,5})Reject("GW_REMOVAL_PLAN",delegate{plan.Image(step);});Reject("GW_REMOVAL_RESUME_STATE",delegate{plan.Find(null);});
        Check(plan.TombstoneName=="removed-"+stopped.InstallationId+"-"+(stopped.Revision+4)+".state");
        // The gateway ran again after a removal that deleted nothing.
        GatewayRecord started=stopped.Copy();started.Revision++;started.Pending="start";started.OperationId=RemovalKey;started.PossiblyRunning=true;Check(!plan.Started(started));
        GatewayRecord foreign=images[1].Copy();foreign.OperationId=RemovalKey;Reject("GW_REMOVAL_RESUME_STATE",delegate{plan.Started(foreign);});
        // A plan that could not describe a removal is never made.
        GatewayRecord running=stopped.Copy();running.Pending="stop";running.OperationId=RemovalKey;running.Phase="imported";running.PossiblyRunning=true;
        foreach(GatewayRecord wrong in new GatewayRecord[]{null,running,images[1],images[2],images[3],images[4]})Check(ImportV2Fails(delegate{new GatewayRemovalPlan(wrong,RemovalFacts(),RemovalBundle(),1,1);}));
        for(int field=0;field<9;field++)foreach(string value in new string[]{null,"","x",new string('A',64),"00000000-0000-0000-0000-000000000000"})
        {string[] facts=RemovalFacts();facts[field]=value;Check(ImportV2Fails(delegate{new GatewayRemovalPlan(stopped,facts,RemovalBundle(),1,1);}));}
        string[] changed=RemovalFacts();changed[1]=changed[0];Reject("GW_REMOVAL_PLAN",delegate{new GatewayRemovalPlan(stopped,changed,RemovalBundle(),1,1);});
        foreach(string hive in new string[]{RemovalFolder,"55667788:0000000000000003:0000000000000004"}){string[] facts=RemovalFacts();facts[8]=hive;Reject("GW_REMOVAL_PLAN",delegate{new GatewayRemovalPlan(stopped,facts,RemovalBundle(),1,1);});}
        foreach(string[] facts in new string[][]{null,new string[8],RemovalFacts().Concat(new string[]{""}).ToArray()})Reject("GW_REMOVAL_PLAN",delegate{new GatewayRemovalPlan(stopped,facts,RemovalBundle(),1,1);});
        foreach(GatewayBundleEntry[] entries in new GatewayBundleEntry[][]{null,new GatewayBundleEntry[0],new GatewayBundleEntry[1],RemovalBundle().Concat(RemovalBundle()).ToArray()})Reject("GW_REMOVAL_PLAN",delegate{new GatewayRemovalPlan(stopped,RemovalFacts(),entries,1,1);});
        foreach(string name in new string[]{"..\\rootfs.tar","rootfs","nul.tar"}){GatewayBundleEntry[] entries=RemovalBundle();entries[0].Name=name;Reject("GW_BUNDLE_FILENAME",delegate{new GatewayRemovalPlan(stopped,RemovalFacts(),entries,1,1);});}
        foreach(long bytes in new long[]{0,-1,8589934593L}){GatewayBundleEntry[] entries=RemovalBundle();entries[1].Bytes=bytes;Reject("GW_REMOVAL_PLAN",delegate{new GatewayRemovalPlan(stopped,RemovalFacts(),entries,1,1);});}
        Reject("GW_REMOVAL_PLAN",delegate{new GatewayRemovalPlan(stopped,RemovalFacts(),RemovalBundle(),0,1);});Reject("GW_REMOVAL_PLAN",delegate{new GatewayRemovalPlan(stopped,RemovalFacts(),RemovalBundle(),1,0);});
        // Callers get copies.
        plan.Bundle[0].Sha256="x";plan.Original.Profile="x";plan.ImageBytes(0)[0]^=1;Check(plan.Bundle[0].Sha256==new string('c',64) && plan.Find(stopped)==0);
        GatewayBuildIdentity build=RemovalBuild(stopped.SourceCommit,stopped.SourceTree);plan.AssertInstallation(build,stopped.MachineSid,stopped.BundleSha256);checks++;
        foreach(GatewayBuildIdentity other in new GatewayBuildIdentity[]{null,RemovalBuild(new string('9',40),stopped.SourceTree),RemovalBuild(stopped.SourceCommit,new string('9',40))})Reject("GW_REMOVAL_RESUME_BUILD",delegate{plan.AssertInstallation(other,stopped.MachineSid,stopped.BundleSha256);});
        Reject("GW_STATE_MACHINE",delegate{plan.AssertInstallation(build,"S-1-5-21-9-9-9",stopped.BundleSha256);});Reject("GW_REMOVAL_RESUME_BUNDLE",delegate{plan.AssertInstallation(build,stopped.MachineSid,new string('9',64));});
    }
    private static void RemovalPlanFileCases()
    {
        GatewayRemovalPlan plan=RemovalPlan();byte[] file=plan.Seal(new TransitionCrypto());
        foreach(IImportTransitionCrypto crypto in new IImportTransitionCrypto[]{null,new TransitionCrypto()})
        {
            GatewayRemovalPlan read=GatewayRemovalPlan.Read(file,crypto);Check(read.Same(plan) && plan.Same(read) && read.HelperPid==4321 && read.HelperBorn==638700000000000000L && read.ArchiveId==RemovalArchive && read.UnregisterOperation==RemovalUnregister);
            Check(read.OwnerOperation==RemovalOwner && read.AuditDigest==new string('a',64) && read.JournalSha256==new string('b',64) && read.WitnessOperation==RemovalWitness && read.KeyGeneration==RemovalKey && read.ProfileIdentity==RemovalFolder && read.HiveIdentity==RemovalHive);
            Check(read.Bundle.Length==2 && read.Bundle[0].Role=="rootfs" && read.Bundle[0].Bytes==900000000 && Enumerable.Range(0,5).All(delegate(int step){return GatewayImportAttemptLog.Equal(read.ImageBytes(step),plan.ImageBytes(step));}));
        }
        string[] facts=RemovalFacts();facts[2]=RemovalKey;GatewayRemovalPlan other=new GatewayRemovalPlan(RemovalStopped(),facts,RemovalBundle(),4321,638700000000000000L);Check(!plan.Same(other) && !plan.Same(null));
        Reject("GW_REMOVAL_PLAN_FORMAT",delegate{GatewayRemovalPlan.Read(null,null);});Reject("GW_REMOVAL_PLAN_FORMAT",delegate{GatewayRemovalPlan.Read(new byte[GatewayRemovalPlan.MaximumBytes+1],null);});
        for(int length=0;length<file.Length;length++){byte[] cut=file.Take(length).ToArray();Check(ImportV2Fails(delegate{GatewayRemovalPlan.Read(cut,null);}));}
        Reject("GW_REMOVAL_PLAN_FORMAT",delegate{GatewayRemovalPlan.Read(file.Concat(new byte[]{0}).ToArray(),null);});
        // Nothing deletes from a changed plan: every byte is under the seal.
        for(int at=0;at<file.Length;at++){byte[] flipped=(byte[])file.Clone();flipped[at]^=1;Check(ImportV2Fails(delegate{GatewayRemovalPlan.Read(flipped,new TransitionCrypto());}));}
        // The seal of one plan does not fit another one.
        byte[] second=other.Seal(new TransitionCrypto());int magic=8,headerLength=BitConverter.ToInt32(file,magic),same=BitConverter.ToInt32(second,magic);Check(headerLength==same);
        byte[] mixed=second.Take(magic+4+same).Concat(file.Skip(magic+4+headerLength)).ToArray();GatewayRemovalPlan.Read(mixed,null);checks++;Check(ImportV2Fails(delegate{GatewayRemovalPlan.Read(mixed,new TransitionCrypto());}));
        Reject("GW_REMOVAL_PLAN",delegate{plan.Seal(null);});
    }
    private static void RemovalHelperCases()
    {
        using(Process own=Process.GetCurrentProcess())
        {
            long born=own.StartTime.ToUniversalTime().Ticks;Func<int,long,GatewayRemovalPlan> planned=delegate(int pid,long ticks){return new GatewayRemovalPlan(RemovalStopped(),RemovalFacts(),RemovalBundle(),pid,ticks);};
            // This process itself, a reused process id, and one that is gone.
            planned(own.Id,born).AssertPriorHelperGone();planned(own.Id,born-1).AssertPriorHelperGone();checks+=2;
            ProcessStartInfo waiting=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"cmd.exe"),"/d /q /k"){UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true};
            using(Process live=Process.Start(waiting))
            {
                int pid=live.Id;long ticks=live.StartTime.ToUniversalTime().Ticks;try{Reject("GW_REMOVAL_RESUME_HELPER_LIVE",delegate{planned(pid,ticks).AssertPriorHelperGone();});}finally{live.Kill();live.WaitForExit();}
                planned(pid,ticks).AssertPriorHelperGone();checks++;
            }
        }
    }
    private static void RemovalContinuationCases()
    {
        GatewayRemovalPlan plan=RemovalPlan();byte[] expected=plan.ImageBytes(1);
        Check(GatewayInterruptedRemovalPolicy.Unfinished(new byte[0],expected) && GatewayInterruptedRemovalPolicy.Unfinished(expected,expected) && GatewayInterruptedRemovalPolicy.Unfinished(new byte[expected.Length],expected));
        for(int length=0;length<expected.Length;length++)
        {
            byte[] cut=expected.Take(length).ToArray(),padded=cut.Concat(new byte[expected.Length-length]).ToArray();Check(GatewayInterruptedRemovalPolicy.Unfinished(cut,expected) && GatewayInterruptedRemovalPolicy.Unfinished(padded,expected));
            byte[] wrong=(byte[])expected.Clone();wrong[length]=(byte)(expected[length]==255?1:expected[length]+1);Check(!GatewayInterruptedRemovalPolicy.Unfinished(wrong,expected));
        }
        Check(!GatewayInterruptedRemovalPolicy.Unfinished(null,expected) && !GatewayInterruptedRemovalPolicy.Unfinished(expected,null) && !GatewayInterruptedRemovalPolicy.Unfinished(expected.Concat(new byte[]{0}).ToArray(),expected));
        string pending=RemovalKey+".pending",state="installation.state",held="installation.lock",tombstone=plan.TombstoneName;
        for(int step=0;step<=GatewayRemovalPlan.RemovedStep;step++)
        {
            bool last=step==GatewayRemovalPlan.RemovedStep;Check(GatewayInterruptedRemovalPolicy.Leftover(new string[]{state,held},step,tombstone)==null);
            if(last){Check(GatewayInterruptedRemovalPolicy.Leftover(new string[]{held,tombstone,state},step,tombstone)==null);Reject("GW_REMOVAL_RESUME_STATE",delegate{GatewayInterruptedRemovalPolicy.Leftover(new string[]{state,held,pending},step,tombstone);});}
            else{Check(GatewayInterruptedRemovalPolicy.Leftover(new string[]{pending,state,held},step,tombstone)==pending);Reject("GW_REMOVAL_RESUME_STATE",delegate{GatewayInterruptedRemovalPolicy.Leftover(new string[]{state,held,tombstone},step,tombstone);});}
            foreach(string[] names in new string[][]{null,new string[0],new string[]{state},new string[]{held},new string[]{state,held,state},new string[]{state,held,"notes.txt"},new string[]{state,held,"x.pending"},new string[]{state,held,pending,RemovalOwner+".pending"},new string[]{state,held,pending+".old"},new string[]{state,held,"removed-"+RemovalKey+"-1.state"}})
                Reject("GW_REMOVAL_RESUME_STATE",delegate{GatewayInterruptedRemovalPolicy.Leftover(names,step,tombstone);});
        }
        GatewayRecord record=plan.Image(1);
        GatewayInterruptedRemovalPolicy.AssertDisk(record,"");GatewayInterruptedRemovalPolicy.AssertDisk(record,record.DiskIdentity);checks+=2;foreach(string disk in new string[]{null,record.StorageIdentity,"x"})Reject("GW_REMOVAL_RESUME_DISK",delegate{GatewayInterruptedRemovalPolicy.AssertDisk(record,disk);});
        foreach(string[] found in new string[][]{new string[0],new string[]{record.Registration},new string[]{record.Registration.ToUpperInvariant()}}){GatewayInterruptedRemovalPolicy.AssertRegistration(record,found);checks++;}
        foreach(string[] found in new string[][]{null,new string[]{"{99999999-9999-4999-8999-999999999999}"},new string[]{record.Registration,"{99999999-9999-4999-8999-999999999999}"}})Reject("GW_REMOVAL_RESUME_REGISTRATION",delegate{GatewayInterruptedRemovalPolicy.AssertRegistration(record,found);});
        foreach(string name in new string[]{null,record.DistributionName})foreach(string path in new string[]{null,record.Storage,@"\\?\"+record.Storage,record.Storage.ToUpperInvariant()}){GatewayInterruptedRemovalPolicy.AssertRegistrationFacts(record,name,path);checks++;}
        Reject("GW_REMOVAL_RESUME_REGISTRATION",delegate{GatewayInterruptedRemovalPolicy.AssertRegistrationFacts(record,"Ubuntu",null);});Reject("GW_REMOVAL_RESUME_REGISTRATION",delegate{GatewayInterruptedRemovalPolicy.AssertRegistrationFacts(record,null,@"C:\other");});
        // Every combination of what can be left of the account and its profile.
        for(int bits=0;bits<32;bits++)
        {
            bool account=(bits&1)!=0,enabled=(bits&2)!=0,mapping=(bits&4)!=0,folder=(bits&8)!=0,hive=(bits&16)!=0;
            GatewayInterruptedRemovalPolicy.OwnerStep? step=null;
            if(!account){if(bits==0)step=GatewayInterruptedRemovalPolicy.OwnerStep.Complete;}
            else if(enabled){if(bits==31)step=GatewayInterruptedRemovalPolicy.OwnerStep.RemoveOwner;}
            else if(!mapping && !folder && !hive)step=GatewayInterruptedRemovalPolicy.OwnerStep.RemoveAccount;
            else if(folder || !hive)step=GatewayInterruptedRemovalPolicy.OwnerStep.FinishProfile;
            if(step.HasValue)Check(GatewayInterruptedRemovalPolicy.Owner(account,enabled,mapping,folder,hive)==step.Value);else Reject("GW_REMOVAL_RESUME_OWNER",delegate{GatewayInterruptedRemovalPolicy.Owner(account,enabled,mapping,folder,hive);});
        }
        // Four folders in every possible pair of places: the archive continues
        // only when the first ones have moved and the others have not.
        for(int source=0;source<16;source++)for(int target=0;target<16;target++)
        {
            bool[] left=Enumerable.Range(0,4).Select(delegate(int bit){return (source>>bit&1)!=0;}).ToArray(),right=Enumerable.Range(0,4).Select(delegate(int bit){return (target>>bit&1)!=0;}).ToArray();
            int moved=Array.IndexOf(new int[]{0,1,3,7,15},target);
            if(moved>=0 && source==15-target)Check(GatewayInterruptedRemovalPolicy.Archived(left,right)==moved);else Reject("GW_REMOVAL_ARCHIVE_LOCATION",delegate{GatewayInterruptedRemovalPolicy.Archived(left,right);});
        }
        Reject("GW_REMOVAL_ARCHIVE_LOCATION",delegate{GatewayInterruptedRemovalPolicy.Archived(null,new bool[1]);});Reject("GW_REMOVAL_ARCHIVE_LOCATION",delegate{GatewayInterruptedRemovalPolicy.Archived(new bool[1],new bool[2]);});Reject("GW_REMOVAL_ARCHIVE_LOCATION",delegate{GatewayInterruptedRemovalPolicy.Archived(new bool[0],new bool[0]);});
    }
    private static string FolderIdentity(string path)
    {using(SafeFileHandle handle=GatewayStageNative.CreateFileW(path,0x20080,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero))return GatewayStageNative.Identity(handle,true);}
    private static void RecordedTreeCases()
    {
        string root=Path.Combine(Path.GetTempPath(),"hyperwatch-recorded-tree-"+Guid.NewGuid().ToString("N")),profile=Path.Combine(root,"profile"),outside=Path.Combine(root,"outside");
        try
        {
            Directory.CreateDirectory(Path.Combine(profile,"AppData","Local","Temp"));Directory.CreateDirectory(outside);File.WriteAllText(Path.Combine(outside,"keep.txt"),"keep");
            File.WriteAllText(Path.Combine(profile,"NTUSER.DAT"),"hive");File.WriteAllText(Path.Combine(profile,"AppData","Local","read only.txt"),"x");
            File.SetAttributes(Path.Combine(profile,"AppData","Local","read only.txt"),FileAttributes.ReadOnly|FileAttributes.Hidden);File.SetAttributes(Path.Combine(profile,"AppData","Local"),FileAttributes.Directory|FileAttributes.ReadOnly);
            string deep=@"\\?\"+profile+@"\AppData\Local\Temp";for(int i=0;i<3;i++){deep+=@"\"+new string((char)('a'+i),120);Check(CreateRecordedFolder(deep,IntPtr.Zero));}
            // A profile holds links to other folders. They must not be followed.
            ProcessStartInfo link=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"cmd.exe"),"/d /c mklink /J \""+Path.Combine(profile,"Application Data")+"\" \""+outside+"\""){UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true};
            using(Process process=Process.Start(link)){process.StandardOutput.ReadToEnd();process.WaitForExit();Check(process.ExitCode==0);}Check(File.Exists(Path.Combine(profile,"Application Data","keep.txt")));
            string identity=FolderIdentity(profile);int fences=0;
            // Another folder under the same name stays as it is.
            Reject("GW_REMOVAL_RESUME_PROFILE",delegate{NativeRecordedTree.Delete(profile,FolderIdentity(outside),delegate{fences++;});});Check(File.Exists(Path.Combine(profile,"NTUSER.DAT")) && fences==0);
            Reject("GW_REMOVAL_RESUME_PROFILE",delegate{NativeRecordedTree.Delete(profile,identity,null);});
            // A file that another program holds for a moment is waited for, for as long as the fence allows it.
            using(new FileStream(Path.Combine(profile,"NTUSER.DAT"),FileMode.Open,FileAccess.Read,FileShare.ReadWrite))
            {Reject("GW_REMOVAL_RESUME_EXPIRED",delegate{NativeRecordedTree.Delete(profile,identity,delegate{if(++fences>4)throw new OwnerFailure("GW_REMOVAL_RESUME_EXPIRED");});});}Check(File.Exists(Path.Combine(profile,"NTUSER.DAT")));fences=0;
            FileStream busy=new FileStream(Path.Combine(profile,"NTUSER.DAT"),FileMode.Open,FileAccess.Read,FileShare.ReadWrite);
            System.Threading.Thread release=new System.Threading.Thread(delegate(){System.Threading.Thread.Sleep(600);busy.Dispose();});release.Start();
            NativeRecordedTree.Delete(profile,identity,delegate{fences++;});release.Join();Check(!Directory.Exists(profile) && fences>0 && File.ReadAllText(Path.Combine(outside,"keep.txt"))=="keep");
            // A folder that is already gone needs nothing.
            NativeRecordedTree.Delete(profile,identity,delegate{});checks++;
        }
        finally{if(Directory.Exists(root))Directory.Delete(root,true);}
    }
    [System.Runtime.InteropServices.DllImport("kernel32.dll",EntryPoint="CreateDirectoryW",CharSet=System.Runtime.InteropServices.CharSet.Unicode,SetLastError=true)]
    [return:System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]private static extern bool CreateRecordedFolder(string path,IntPtr security);
}
